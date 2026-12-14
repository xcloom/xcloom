pub(crate) fn make_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn make_mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 100];
    payload[0] = 0;
    payload[12..16].copy_from_slice(&timescale.to_be_bytes());
    payload[16..20].copy_from_slice(&duration.to_be_bytes());
    make_box(b"mvhd", &payload)
}

pub(crate) fn make_mvhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
    let mut payload = vec![0u8; 112];
    payload[0] = 1;
    payload[20..24].copy_from_slice(&timescale.to_be_bytes());
    payload[24..32].copy_from_slice(&duration.to_be_bytes());
    make_box(b"mvhd", &payload)
}

pub(crate) fn make_mdhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    payload[0] = 0;
    payload[12..16].copy_from_slice(&timescale.to_be_bytes());
    payload[16..20].copy_from_slice(&duration.to_be_bytes());
    make_box(b"mdhd", &payload)
}

pub(crate) fn make_hdlr_vide() -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    payload[8..12].copy_from_slice(b"vide");
    make_box(b"hdlr", &payload)
}

pub(crate) fn make_stsz(sample_count: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 12];
    payload[8..12].copy_from_slice(&sample_count.to_be_bytes());
    make_box(b"stsz", &payload)
}

pub(crate) fn make_avc1_trak_full(
    width: u16,
    height: u16,
    mdhd_timescale: Option<u32>,
    mdhd_duration: Option<u32>,
    frame_count: Option<u32>,
) -> Vec<u8> {
    let mut avc1_payload = vec![0u8; 78];
    avc1_payload[24..26].copy_from_slice(&width.to_be_bytes());
    avc1_payload[26..28].copy_from_slice(&height.to_be_bytes());
    let avc1 = make_box(b"avc1", &avc1_payload);

    let mut stsd_payload = Vec::new();
    stsd_payload.extend_from_slice(&0u32.to_be_bytes());
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&avc1);
    let stsd = make_box(b"stsd", &stsd_payload);

    let mut stbl_payload = stsd;
    if let Some(cnt) = frame_count {
        stbl_payload.extend_from_slice(&make_stsz(cnt));
    }
    let stbl = make_box(b"stbl", &stbl_payload);
    let minf = make_box(b"minf", &stbl);

    let mut mdia_payload = make_hdlr_vide();
    if let (Some(ts), Some(dur)) = (mdhd_timescale, mdhd_duration) {
        mdia_payload.extend_from_slice(&make_mdhd_v0(ts, dur));
    }
    mdia_payload.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_payload);
    make_box(b"trak", &mdia)
}

pub(crate) fn build_minimal_valid_mp4(timescale: u32, duration: u32, w: u16, h: u16) -> Vec<u8> {
    build_valid_mp4_with_track(
        timescale,
        duration,
        Some((timescale, duration)),
        Some(60),
        w,
        h,
        32,
    )
}

pub(crate) fn build_valid_mp4_with_track(
    mvhd_timescale: u32,
    mvhd_duration: u32,
    mdhd: Option<(u32, u32)>,
    frame_count: Option<u32>,
    w: u16,
    h: u16,
    mdat_len: usize,
) -> Vec<u8> {
    let mut ftyp_payload = Vec::new();
    ftyp_payload.extend_from_slice(b"isom");
    ftyp_payload.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    ftyp_payload.extend_from_slice(b"isomavc1");
    let ftyp = make_box(b"ftyp", &ftyp_payload);

    let mut moov_payload = make_mvhd_v0(mvhd_timescale, mvhd_duration);
    moov_payload.extend_from_slice(&make_avc1_trak_full(
        w,
        h,
        mdhd.map(|(t, _)| t),
        mdhd.map(|(_, d)| d),
        frame_count,
    ));
    let moov = make_box(b"moov", &moov_payload);

    let mdat = make_box(b"mdat", &vec![0u8; mdat_len]);

    let mut out = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);
    out.extend_from_slice(&mdat);
    out
}
