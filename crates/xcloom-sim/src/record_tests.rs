use super::*;

#[test]
fn record_video_args_include_normalized_display_and_codec() {
    let args = build_simctl_record_video_args(
        "11111111-2222-4333-8444-555555555555",
        Some(SimDisplayTarget::Primary1),
        "H264",
        Path::new("/tmp/raw.mp4"),
    );
    assert_eq!(
        args,
        vec![
            OsString::from("simctl"),
            OsString::from("io"),
            OsString::from("11111111-2222-4333-8444-555555555555"),
            OsString::from("recordVideo"),
            OsString::from("--codec=h264"),
            OsString::from("--display=primary-1"),
            OsString::from("--force"),
            OsString::from("/tmp/raw.mp4"),
        ]
    );
}

#[test]
fn record_video_args_omit_display_when_none() {
    let args = build_simctl_record_video_args(
        "11111111-2222-4333-8444-555555555555",
        None,
        "hevc",
        Path::new("/tmp/raw.mp4"),
    );
    assert!(!args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--display")));
    assert!(args.contains(&OsString::from("--codec=hevc")));
}

#[test]
fn ffmpeg_cfr_args_use_fps_mode_not_legacy_vsync() {
    let args = build_ffmpeg_cfr_args(Path::new("/tmp/in.mp4"), Path::new("/tmp/out.mp4"), 60);
    let strs: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(strs.contains(&"-fps_mode".to_string()));
    assert!(strs.contains(&"cfr".to_string()));
    assert!(!strs.contains(&"-vsync".to_string()));
    assert!(strs.contains(&"60".to_string()));
    assert!(strs.contains(&"+faststart".to_string()));
}

#[test]
fn validate_record_options_rejects_bad_codec_and_fps() {
    let mut opts = SimVideoRecordOptions::new(PathBuf::from("/tmp/out.mp4"));
    assert!(validate_record_options(&opts).is_ok());

    opts.fps = 0;
    assert!(validate_record_options(&opts).is_ok());

    opts.fps = 240;
    assert!(validate_record_options(&opts).is_err());

    opts.fps = 60;
    opts.codec = "vp9".to_string();
    assert!(validate_record_options(&opts).is_err());

    opts.codec = "h264".to_string();
    opts.out_path = PathBuf::new();
    assert!(validate_record_options(&opts).is_err());
}

#[test]
fn copy_staged_video_creates_parent_dirs_and_replaces_existing_file() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("raw.mp4");
    fs::write(&src, b"ftypmp42-payload").unwrap();
    let dst = td.path().join("nested").join("demo.mp4");
    let bytes = copy_staged_video_to_destination(&src, &dst).unwrap();
    assert_eq!(bytes, 16);
    assert_eq!(fs::read(&dst).unwrap(), b"ftypmp42-payload");
}
