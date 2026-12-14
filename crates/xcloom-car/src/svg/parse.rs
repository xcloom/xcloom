//! Hardened `quick-xml` SVG document parser with XXE, entity-expansion, depth, node, and attribute guards.

use super::unsupported;
use anyhow::{bail, Result};

#[derive(Debug, Clone, Default)]
pub(crate) struct XmlElement {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlElement>,
    pub text: String,
}

impl XmlElement {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Local element name (`svg:path` -> `path`).
    pub fn local(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }

    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a XmlElement)) {
        f(self);
        for c in &self.children {
            c.walk(f);
        }
    }
}

const MAX_XML_DEPTH: usize = 256;
const MAX_XML_NODES: usize = 200_000;
const MAX_XML_ATTRS_PER_ELEMENT: usize = 1024;

/// Reject any `<!ENTITY>` declaration or parameter entity reference (`%name;`) inside a
/// `<!DOCTYPE ...>` payload, while permitting external DTD identifiers (never fetched) and
/// entity-free internal subsets (`<!ELEMENT>`, `<!ATTLIST>`, `<!NOTATION>`, comments, PIs).
fn validate_doctype_payload(payload: &str) -> Result<()> {
    let bytes = payload.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' | b'\'' => {
                let q = bytes[pos] as char;
                pos += 1;
                let Some(rel) = payload[pos..].find(q) else {
                    bail!("malformed XML: unterminated literal in <!DOCTYPE");
                };
                pos += rel + 1;
            }
            b'[' => {
                pos += 1;
                let mut closed_subset = false;
                while pos < bytes.len() {
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos >= bytes.len() {
                        break;
                    }
                    let rest = &payload[pos..];
                    if rest.starts_with(']') {
                        pos += 1;
                        closed_subset = true;
                        break;
                    } else if let Some(after_comment) = rest.strip_prefix("<!--") {
                        let Some(rel) = after_comment.find("-->") else {
                            bail!("malformed XML: missing '-->'");
                        };
                        pos += 4 + rel + 3;
                    } else if let Some(after_pi) = rest.strip_prefix("<?") {
                        let Some(rel) = after_pi.find("?>") else {
                            bail!("malformed XML: missing '?>'");
                        };
                        pos += 2 + rel + 2;
                    } else if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case("<!ENTITY") {
                        return unsupported("SVG declares an XML entity (<!ENTITY>); entity declarations are rejected (XML bomb / XXE guard)");
                    } else if rest.starts_with("<!") {
                        pos += 2;
                        let mut closed_decl = false;
                        while pos < bytes.len() {
                            match bytes[pos] {
                                b'"' | b'\'' => {
                                    let q = bytes[pos] as char;
                                    pos += 1;
                                    let Some(rel) = payload[pos..].find(q) else {
                                        bail!("malformed XML: unterminated literal");
                                    };
                                    pos += rel + 1;
                                }
                                b'>' => {
                                    pos += 1;
                                    closed_decl = true;
                                    break;
                                }
                                _ => pos += 1,
                            }
                        }
                        if !closed_decl {
                            bail!("malformed XML: unterminated markup declaration");
                        }
                    } else if rest.starts_with('%') {
                        bail!("SVG uses a parameter entity in its DOCTYPE; rejected (XML bomb / XXE guard)");
                    } else {
                        bail!("malformed XML: unexpected content in DOCTYPE internal subset");
                    }
                }
                if !closed_subset {
                    bail!("malformed XML: unterminated DOCTYPE internal subset");
                }
            }
            _ => pos += 1,
        }
    }
    Ok(())
}

fn decode_xml_entities(raw: &str) -> Result<String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    match quick_xml::escape::unescape_with(raw, quick_xml::escape::resolve_xml_entity) {
        Ok(cow) => Ok(cow.into_owned()),
        Err(quick_xml::escape::EscapeError::UnrecognizedEntity(range, _)) => {
            let name = raw
                .get(range)
                .unwrap_or("")
                .trim_start_matches('&')
                .trim_end_matches(';');
            unsupported(format!(
                "XML references entity &{name}; which is never expanded (only the five predefined XML entities and character references are allowed)"
            ))
        }
        Err(err) => bail!("malformed XML entity reference: {err}"),
    }
}

fn extract_xml_attrs(e: &quick_xml::events::BytesStart<'_>) -> Result<Vec<(String, String)>> {
    let mut attrs = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| anyhow::anyhow!("malformed XML attribute: {err}"))?;
        if attrs.len() >= MAX_XML_ATTRS_PER_ELEMENT {
            bail!("XML element has more than {MAX_XML_ATTRS_PER_ELEMENT} attributes");
        }
        let key = attr.key.as_ref();
        let raw_val: &str = attr.value.as_ref();
        if raw_val.contains('<') {
            bail!("malformed XML: '<' in attribute value");
        }
        let val = decode_xml_entities(raw_val)?;
        attrs.push((key.to_string(), val));
    }
    Ok(attrs)
}

/// Parse an XML document via `quick-xml` with strict XXE / entity-expansion / depth / node /
/// attribute defenses; returns the root element.
pub(crate) fn parse_xml(bytes: &[u8]) -> Result<XmlElement> {
    use quick_xml::events::Event;

    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        bail!("malformed XML: duplicate UTF-8 BOM");
    }
    let s = std::str::from_utf8(bytes).map_err(|_| anyhow::anyhow!("SVG is not UTF-8 text"))?;

    let mut reader = quick_xml::Reader::from_str(s);
    reader.config_mut().check_end_names = true;
    reader.config_mut().check_comments = true;

    let mut stack: Vec<XmlElement> = Vec::new();
    let mut root: Option<XmlElement> = None;
    let mut nodes: usize = 0;

    loop {
        let event_start = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if root.is_some() && stack.is_empty() {
                    bail!("malformed XML: content after the root element");
                }
                if stack.len() > MAX_XML_DEPTH {
                    bail!("XML nesting deeper than {MAX_XML_DEPTH} levels");
                }
                nodes += 1;
                if nodes > MAX_XML_NODES {
                    bail!("XML has more than {MAX_XML_NODES} elements");
                }
                let name = e.name().as_ref().to_string();
                let attrs = extract_xml_attrs(&e)?;
                stack.push(XmlElement {
                    name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                });
            }
            Ok(Event::Empty(e)) => {
                if root.is_some() && stack.is_empty() {
                    bail!("malformed XML: content after the root element");
                }
                if stack.len() > MAX_XML_DEPTH {
                    bail!("XML nesting deeper than {MAX_XML_DEPTH} levels");
                }
                nodes += 1;
                if nodes > MAX_XML_NODES {
                    bail!("XML has more than {MAX_XML_NODES} elements");
                }
                let name = e.name().as_ref().to_string();
                let attrs = extract_xml_attrs(&e)?;
                let el = XmlElement {
                    name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(el);
                } else {
                    root = Some(el);
                }
            }
            Ok(Event::End(_)) => {
                let el = stack
                    .pop()
                    .ok_or_else(|| anyhow::anyhow!("malformed XML: unexpected closing tag"))?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(el);
                } else {
                    root = Some(el);
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.xml_content(quick_xml::XmlVersion::Implicit1_0);
                if let Some(top) = stack.last_mut() {
                    if text.contains('&') {
                        bail!("malformed XML: '&' without a terminating ';'");
                    }
                    top.text.push_str(&text);
                } else if !text.bytes().all(|b| b.is_ascii_whitespace()) {
                    if root.is_some() {
                        bail!("malformed XML: content after the root element");
                    } else {
                        bail!("malformed XML: text before the root element");
                    }
                }
            }
            Ok(Event::CData(e)) => {
                let Some(top) = stack.last_mut() else {
                    if root.is_some() {
                        bail!("malformed XML: content after the root element");
                    } else {
                        bail!("malformed XML: text before the root element");
                    }
                };
                top.text.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) => {
                let Some(top) = stack.last_mut() else {
                    if root.is_some() {
                        bail!("malformed XML: content after the root element");
                    } else {
                        bail!("malformed XML: text before the root element");
                    }
                };
                let ref_name: &str = e.as_ref();
                if let Some(resolved) = quick_xml::escape::resolve_xml_entity(ref_name) {
                    top.text.push_str(resolved);
                } else if ref_name.starts_with('#') {
                    let ch = e
                        .resolve_char_ref()
                        .map_err(|err| {
                            anyhow::anyhow!("malformed character reference &{ref_name};: {err}")
                        })?
                        .ok_or_else(|| {
                            anyhow::anyhow!("invalid character reference &{ref_name};")
                        })?;
                    top.text.push(ch);
                } else {
                    return unsupported(format!(
                        "XML references entity &{ref_name}; which is never expanded (only the five predefined XML entities and character references are allowed)"
                    ));
                }
            }
            Ok(Event::DocType(e)) => {
                let event_end = reader.buffer_position() as usize;
                let raw_decl = s.get(event_start..event_end).unwrap_or("");
                if !raw_decl.trim_start().starts_with("<!DOCTYPE") {
                    bail!("malformed XML: DOCTYPE declaration must use uppercase '<!DOCTYPE'");
                }
                if !stack.is_empty() {
                    bail!("malformed XML: markup declaration inside an element");
                }
                if root.is_some() {
                    bail!("malformed XML: content after the root element");
                }
                validate_doctype_payload(e.as_ref())?;
            }
            Ok(Event::Decl(_)) => {
                if !stack.is_empty() || root.is_some() {
                    bail!("malformed XML: unexpected XML declaration");
                }
            }
            Ok(Event::Comment(_) | Event::PI(_)) => {}
            Ok(Event::Eof) => break,
            Err(err) => bail!("malformed XML: {err}"),
        }
    }

    if let Some(open) = stack.last() {
        bail!("malformed XML: element <{}> is not closed", open.name);
    }
    root.ok_or_else(|| anyhow::anyhow!("malformed XML: no root element"))
}
