use super::*;

#[test]
fn full_pixel_rect_is_opaque_and_half_pixel_edge_is_half_covered() {
    let mut p = Path::new();
    p.rect(1.0, 1.0, 2.0, 1.5);
    let m = fill_mask(&p, 4, 4, FillRule::NonZero);
    assert_eq!(m[4 + 1], 255);
    assert_eq!(m[4 + 2], 255);
    assert_eq!(m[2 * 4 + 1], 128);
    assert_eq!(m[0], 0);
    assert_eq!(m[3 * 4 + 3], 0);
}

#[test]
fn opposite_winding_hole_is_empty_and_even_odd_matches() {
    let mut p = Path::new();
    p.rect(0.0, 0.0, 6.0, 6.0);
    // inner square, opposite direction
    p.move_to((2.0, 2.0));
    p.line_to((2.0, 4.0));
    p.line_to((4.0, 4.0));
    p.line_to((4.0, 2.0));
    p.close();
    let nz = fill_mask(&p, 6, 6, FillRule::NonZero);
    assert_eq!(nz[3 * 6 + 3], 0);
    assert_eq!(nz[0], 255);
    let mut q = Path::new();
    q.rect(0.0, 0.0, 6.0, 6.0);
    q.rect(2.0, 2.0, 2.0, 2.0);
    let eo = fill_mask(&q, 6, 6, FillRule::EvenOdd);
    assert_eq!(eo[3 * 6 + 3], 0);
    assert_eq!(eo[0], 255);
}

#[test]
fn shapes_outside_the_canvas_keep_winding_and_never_panic() {
    let mut p = Path::new();
    p.rect(-10.0, -3.0, 13.5, 100.0);
    let m = fill_mask(&p, 5, 5, FillRule::NonZero);
    for y in 0..5 {
        assert_eq!(&m[y * 5..y * 5 + 3], &[255, 255, 255]);
        assert_eq!(m[y * 5 + 3], 128);
        assert_eq!(m[y * 5 + 4], 0);
    }
    let mut huge = Path::new();
    huge.ellipse(1e7, -1e7, 1e9, 1e9);
    let _ = fill_mask(&huge, 3, 3, FillRule::EvenOdd);
}

#[test]
fn circle_area_is_close_to_pi_r_squared() {
    let mut p = Path::new();
    p.ellipse(16.0, 16.0, 10.0, 10.0);
    let m = fill_mask(&p, 32, 32, FillRule::NonZero);
    let area: f64 = m.iter().map(|&a| a as f64 / 255.0).sum();
    assert!((area - std::f64::consts::PI * 100.0).abs() < 2.0, "{area}");
}

#[test]
fn control_bounds_include_control_points_like_cgpathgetboundingbox() {
    let mut p = Path::new();
    p.move_to((0.0, 0.0));
    p.cubic_to((0.0, 10.0), (10.0, 10.0), (10.0, 0.0));
    p.quad_to((5.0, -4.0), (0.0, 0.0));
    assert_eq!(p.control_bounds(), Some((0.0, -4.0, 10.0, 10.0)));
}

#[test]
fn premultiplied_source_over_rounds_like_coregraphics() {
    let mut c = Canvas::new(1, 1);
    c.fill(&[243], [32, 192, 64], 1.0);
    assert_eq!(c.px, vec![30, 183, 61, 243]);
}
