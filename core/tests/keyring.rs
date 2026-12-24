use pqrkit::{Error, Keyring, Wrapping, seal_to};

const CHUNK: usize = 64 * 1024;
const SIZES: [usize; 8] = [
    0,
    1,
    1000,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    3 * CHUNK + 7,
];

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn opens_what_it_sealed() {
    let ring = Keyring::new();
    for data in SIZES.map(sample) {
        assert_eq!(ring.open(&ring.seal(&data, b"ctx"), b"ctx").unwrap(), data);
        let sealed = seal_to(ring.public_key(), &data, b"ctx").unwrap();
        assert_eq!(ring.open(&sealed, b"ctx").unwrap(), data);
    }
}

#[test]
fn rejects_every_changed_byte_and_every_truncation() {
    let ring = Keyring::new();
    for sealed in [
        ring.seal(b"secret", b"ctx"),
        seal_to(ring.public_key(), b"secret", b"ctx").unwrap(),
    ] {
        for i in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[i] ^= 1;
            assert_eq!(ring.open(&damaged, b"ctx"), Err(Error::Open), "byte {i}");
            assert_eq!(
                ring.open(&sealed[..i], b"ctx"),
                Err(Error::Open),
                "length {i}"
            );
        }
        assert_eq!(
            ring.open(&[&sealed[..], &[0]].concat(), b"ctx"),
            Err(Error::Open)
        );
    }
}

#[test]
fn rejects_another_key_or_context() {
    let ring = Keyring::new();
    let sealed = ring.seal(b"secret", b"tenant-1");
    assert_eq!(ring.open(&sealed, b"tenant-2"), Err(Error::Open));
    assert_eq!(ring.open(&sealed, b""), Err(Error::Open));
    assert_eq!(Keyring::new().open(&sealed, b"tenant-1"), Err(Error::Open));
}

#[test]
fn never_repeats_a_ciphertext() {
    let ring = Keyring::new();
    assert_ne!(ring.seal(b"same", b""), ring.seal(b"same", b""));
}

#[test]
fn rotation_keeps_old_data_until_the_key_is_forgotten() {
    let mut ring = Keyring::new();
    let old_id = ring.ids()[0];
    let old = ring.seal(b"old", b"");
    let old_public = seal_to(ring.public_key(), b"old", b"").unwrap();

    let new_id = ring.rotate();
    assert_eq!(ring.ids(), [old_id, new_id]);
    let new = ring.seal(b"new", b"");
    assert_eq!(ring.open(&old, b"").unwrap(), b"old");
    assert_eq!(ring.open(&old_public, b"").unwrap(), b"old");

    assert!(matches!(ring.forget(new_id), Err(Error::Input(_))));
    ring.forget(old_id).unwrap();
    assert!(matches!(ring.forget(old_id), Err(Error::Input(_))));
    assert_eq!(ring.open(&old, b""), Err(Error::Open));
    assert_eq!(ring.open(&old_public, b""), Err(Error::Open));
    assert_eq!(ring.open(&new, b"").unwrap(), b"new");
}

#[test]
fn exports_and_imports_all_keys() {
    let mut ring = Keyring::new();
    let sealed = ring.seal(b"data", b"");
    ring.rotate();
    let key = [7; 32];

    let by_key = ring.export(Wrapping::Key(&key));
    let by_password = ring.export(Wrapping::Password("correct horse"));
    let both = Wrapping::PasswordAndKey("correct horse", &key);
    let by_both = ring.export(both);
    for restored in [
        Keyring::import(&by_key, Wrapping::Key(&key)).unwrap(),
        Keyring::import(&by_password, Wrapping::Password("correct horse")).unwrap(),
        Keyring::import(&by_both, Wrapping::PasswordAndKey("correct horse", &key)).unwrap(),
    ] {
        assert_eq!(restored.ids(), ring.ids());
        assert_eq!(restored.open(&sealed, b"").unwrap(), b"data");
    }

    assert!(Keyring::import(&by_key, Wrapping::Key(&[8; 32])).is_err());
    assert!(Keyring::import(&by_password, Wrapping::Password("wrong")).is_err());
    assert!(Keyring::import(&by_key, Wrapping::Password("correct horse")).is_err());
    assert!(Keyring::import(&sealed, Wrapping::Key(&key)).is_err());
    for wrong in [
        Wrapping::PasswordAndKey("correct horse", &[8; 32]),
        Wrapping::PasswordAndKey("wrong", &key),
        Wrapping::Password("correct horse"),
        Wrapping::Key(&key),
    ] {
        assert!(Keyring::import(&by_both, wrong).is_err());
    }

    let mut unaffordable = by_password.clone();
    unaffordable[2..10].fill(0xff);
    let started = std::time::Instant::now();
    assert!(Keyring::import(&unaffordable, Wrapping::Password("correct horse")).is_err());
    assert!(started.elapsed().as_millis() < 100);
    assert!(ring.open(&by_key, b"").is_err());
}

#[test]
fn streams_and_one_shot_messages_share_one_format() {
    let ring = Keyring::new();
    for (data, step) in SIZES
        .map(sample)
        .into_iter()
        .zip([1, 1, 7, 1000, CHUNK, 4096, 100_000, 65_552])
    {
        let mut sealer = ring.sealer(b"file");
        let mut sealed: Vec<u8> = data
            .chunks(step)
            .flat_map(|part| sealer.update(part))
            .collect();
        sealed.extend(sealer.finish());
        assert_eq!(ring.open(&sealed, b"file").unwrap(), data);

        let mut opener = ring.opener(b"file");
        let mut opened: Vec<u8> = sealed
            .chunks(step)
            .flat_map(|part| opener.update(part).unwrap())
            .collect();
        opened.extend(opener.finish().unwrap());
        assert_eq!(opened, data);
    }
}

#[test]
fn streams_detect_missing_and_reordered_chunks() {
    let ring = Keyring::new();
    let sealed = ring.seal(&sample(3 * CHUNK), b"");
    let prefix = 10 + 24 + 32;
    let chunk = CHUNK + 16;
    let (head, body) = sealed.split_at(prefix);
    let parts: Vec<&[u8]> = body.chunks(chunk).collect();
    assert_eq!(parts.len(), 3);

    for order in [
        vec![0, 1],
        vec![0, 2],
        vec![1, 0, 2],
        vec![0, 1, 1, 2],
        vec![2],
        vec![0, 1, 2, 2],
    ] {
        let forged: Vec<u8> = std::iter::once(head)
            .chain(order.iter().map(|&i| parts[i]))
            .flatten()
            .copied()
            .collect();
        assert_eq!(ring.open(&forged, b""), Err(Error::Open), "{order:?}");
    }
}

#[test]
fn an_unfinished_or_damaged_stream_never_finishes() {
    let ring = Keyring::new();
    let mut sealed = ring.seal(&sample(3 * CHUNK), b"");
    assert!(ring.opener(b"").finish().is_err());
    let mut opener = ring.opener(b"");
    opener.update(&sealed[..sealed.len() - 1]).unwrap();
    assert!(opener.finish().is_err());

    sealed[100] ^= 1;
    let mut opener = ring.opener(b"");
    assert!(
        sealed
            .chunks(10_000)
            .any(|part| opener.update(part).is_err())
    );
    assert!(opener.finish().is_err());
}

#[test]
fn arbitrary_input_is_rejected_without_panicking() {
    let ring = Keyring::new();
    let mut state = 1u64;
    for round in 0..20_000 {
        let mut data: Vec<u8> = (0..round % 200)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect();
        if round % 2 == 0 && data.len() > 10 {
            data[0] = 1;
            data[1] = 1 + data[1] % 7;
            data[2..10].copy_from_slice(&ring.ids()[0]);
        }
        assert!(ring.open(&data, b"").is_err());
        assert!(Keyring::import(&data, Wrapping::Key(&[0; 32])).is_err());
        assert!(seal_to(&data, b"", b"").is_err());
    }
}
