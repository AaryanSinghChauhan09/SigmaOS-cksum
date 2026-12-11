use pretty_assertions::assert_eq;
use sigmaos_cksum::posix_cksum;

#[test]
fn empty() {
    assert_eq!(posix_cksum(b""), (4294967295, 0));
}

#[test]
fn hello() {
    assert_eq!(posix_cksum(b"hello\n"), (3015617425, 6));
}

#[test]
fn single_byte() {
    assert_eq!(posix_cksum(b"a"), (1220704766, 1));
}

#[test]
fn abc() {
    assert_eq!(posix_cksum(b"abc"), (1219131554, 3));
}
