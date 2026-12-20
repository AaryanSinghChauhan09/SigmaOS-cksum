//! Faithful port of the GNU coreutils cksum(1): digest.c
//! HASH_ALGO_CKSUM framework (all algorithms, --base64/--raw/
//! --untagged/--debug/-l/--tag + check mode) over crc_sum_stream
//! (cksum.c), bsd/sysv sums (sum.c), MD5, SHA-1, SHA-2, BLAKE2b, SM3.
#![allow(missing_docs)]
// SAFETY: unsafe is confined to libc FFI (locale/errno/fs ops),
// matching the established SigmaOS port pattern.
#![allow(unsafe_code)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

// ==================================================================
// shell_escape (non-always) quoting — quotearg_n_style(1,
// shell_escape_quoting_style) for diagnose_leading_hyphen.
// ==================================================================

/// shell_escape_quoting_style without colon quoting: quotes only
/// when the name contains shell-special characters.
pub fn quote_shell(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, false, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

// ==================================================================
// split.c — support core
// ==================================================================

fn errno_val() -> i32 {
    // SAFETY: __errno_location.
    unsafe { *libc::__errno_location() }
}
fn stderr_write(b: &[u8]) {
    // SAFETY: write stderr.
    unsafe {
        libc::write(libc::STDERR_FILENO, b.as_ptr() as *const _, b.len());
    }
}

fn stdout_write(b: &[u8]) {
    // SAFETY: write stdout.
    unsafe {
        libc::write(libc::STDOUT_FILENO, b.as_ptr() as *const _, b.len());
    }
}

// ==================================================================
// md5 (RFC 1321) — existing SigmaOS implementation
// ==================================================================

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn f(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b & c | !b & d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn g(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b & d | c & !d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn h(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b ^ c ^ d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn i(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(c ^ (b | !d))
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}

/// Compute MD5 digest of data, return 16 bytes.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    // padding
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for j in 0..64 {
            let (f1, g_idx) = match j {
                0..=15 => (0u8, j),
                16..=31 => (1, (5 * j + 1) % 16),
                32..=47 => (2, (3 * j + 5) % 16),
                _ => (3, (7 * j) % 16),
            };
            let res = match f1 {
                0 => f(a, b, c, d, m[g_idx], S[j], K[j]),
                1 => g(a, b, c, d, m[g_idx], S[j], K[j]),
                2 => h(a, b, c, d, m[g_idx], S[j], K[j]),
                _ => i(a, b, c, d, m[g_idx], S[j], K[j]),
            };
            a = d;
            d = c;
            c = b;
            b = res;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Streaming MD5 context for hashing large inputs without buffering.
#[derive(Debug)]
pub struct Md5Ctx {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Md5Ctx {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5Ctx {
    /// Create a new context in the initial MD5 state.
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, chunk: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for j in 0..64 {
            let (round, g_idx) = match j {
                0..=15 => (0u8, j),
                16..=31 => (1, (5 * j + 1) % 16),
                32..=47 => (2, (3 * j + 5) % 16),
                _ => (3, (7 * j) % 16),
            };
            let res = match round {
                0 => f(a, b, c, d, m[g_idx], S[j], K[j]),
                1 => g(a, b, c, d, m[g_idx], S[j], K[j]),
                2 => h(a, b, c, d, m[g_idx], S[j], K[j]),
                _ => i(a, b, c, d, m[g_idx], S[j], K[j]),
            };
            a = d;
            d = c;
            c = b;
            b = res;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }

    /// Feed bytes into the digest.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let chunk = self.buf;
                self.compress(&chunk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.compress(&chunk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalize and return the 16-byte digest.
    pub fn finish(self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.finish_len(bit_len)
    }

    /// Finalize using an explicit pre-padding bit length.
    pub fn finish_len(mut self, bit_len: u64) -> [u8; 16] {
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append the 64-bit little-endian bit length without routing through
        // update(), whose total_len accounting is irrelevant at this point.
        for i in 0..8 {
            self.buf[self.buf_len] = ((bit_len >> (8 * i)) & 0xff) as u8;
            self.buf_len += 1;
            if self.buf_len == 64 {
                let chunk = self.buf;
                self.compress(&chunk);
                self.buf_len = 0;
            }
        }
        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Convenience: streaming hex digest of a reader.
pub fn hex_digest_reader<R: std::io::Read>(mut r: R) -> std::io::Result<String> {
    let mut ctx = Md5Ctx::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.wrapping_add(n as u64);
        ctx.update(&buf[..n]);
    }
    Ok(ctx
        .finish_len(total.wrapping_mul(8))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Hex-encode digest.
pub fn hex_digest(data: &[u8]) -> String {
    md5(data).iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod streaming_tests {
    use super::*;

    #[test]
    fn streaming_matches_oneshot_across_chunk_boundaries() {
        for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let oneshot = hex_digest(&data);
            let mut ctx = Md5Ctx::new();
            for chunk in data.chunks(7) {
                ctx.update(chunk);
            }
            let streamed: String = ctx.finish().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(oneshot, streamed, "len={len}");
        }
    }

    #[test]
    fn streaming_reader_matches() {
        let data = b"The quick brown fox jumps over the lazy dog";
        let via_reader = hex_digest_reader(&data[..]).unwrap();
        assert_eq!(hex_digest(data), via_reader);
    }

    #[test]
    fn known_vectors() {
        assert_eq!(hex_digest(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_digest(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}

// ==================================================================
// Hash algorithms — crc (cksum.c), bsd/sysv (sum.c), md5 (have),
// sha1, sha2, blake2b, sm3
// ==================================================================

extern "C" {
    static stdin: *mut libc::FILE;
}

/// Read helper: fread loop into `consume` chunks; returns Err(errno)
/// on read error, Ok(()) at EOF.
fn fp_read_all<F: FnMut(&[u8])>(fp: *mut libc::FILE, mut consume: F) -> Result<(), i32> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: fp valid FILE*, buf writable.
        let n = unsafe { libc::fread(buf.as_mut_ptr() as *mut _, 1, buf.len(), fp) };
        if n > 0 {
            consume(&buf[..n as usize]);
        }
        if n < buf.len() {
            // SAFETY: ferror on valid stream.
            if unsafe { libc::ferror(fp) } != 0 {
                return Err(errno_val());
            }
            return Ok(());
        }
    }
}

// ---------- CRC (cksum.c slice8 path; PCLMUL is result-identical) ----------

const CRC_GEN: u32 = (1 << 26)
    | (1 << 23)
    | (1 << 22)
    | (1 << 16)
    | (1 << 12)
    | (1 << 11)
    | (1 << 10)
    | (1 << 8)
    | (1 << 7)
    | (1 << 5)
    | (1 << 4)
    | (1 << 2)
    | (1 << 1)
    | (1 << 0);
const CRC_SBIT: u32 = 1 << 31;

fn crc_remainder(m: u32, r: &[u32; 8]) -> u32 {
    let mut rem = 0u32;
    for (i, &ri) in r.iter().enumerate() {
        if (1u32 << i) & m != 0 {
            rem ^= ri;
        }
    }
    rem
}

fn crc_table() -> [[u32; 256]; 8] {
    let mut r = [0u32; 8];
    r[0] = CRC_GEN;
    for i in 1..8 {
        r[i] = (r[i - 1] << 1) ^ if r[i - 1] & CRC_SBIT != 0 { CRC_GEN } else { 0 };
    }
    let mut crctab = [[0u32; 256]; 8];
    for i in 0..256u32 {
        crctab[0][i as usize] = crc_remainder(i, &r);
    }
    for i in 0..256usize {
        let mut crc = 0u32;
        crc = (crc << 8) ^ crctab[0][(((crc >> 24) ^ (i as u32 & 0xff)) & 0xff) as usize];
        for offset in 1..8 {
            crc = (crc << 8) ^ crctab[0][((crc >> 24) & 0xff) as usize];
            crctab[offset][i] = crc;
        }
    }
    crctab
}

/// crc_sum_stream equivalent: returns (crc_out, length).
/// crc_out = ~crc after folding length bytes, as u32.
fn crc_sum_stream(fp: *mut libc::FILE) -> Result<(u32, u64), i32> {
    static TABLE: std::sync::OnceLock<[[u32; 256]; 8]> = std::sync::OnceLock::new();
    let crctab = TABLE.get_or_init(crc_table);
    let mut crc: u32 = 0;
    let mut length: u64 = 0;
    let mut tail: Vec<u8> = Vec::with_capacity(8);

    // Process stream; accumulate into `pending` so we can do the
    // 8-byte slice8 path. Simpler: buffer whole reads of 65536 like GNU.
    let mut buf = vec![0u8; 1 << 16];
    loop {
        // SAFETY: fread into buf.
        let bytes_read =
            unsafe { libc::fread(buf.as_mut_ptr() as *mut _, 1, 1 << 16, fp) } as usize;
        if bytes_read == 0 {
            break;
        }
        if length.checked_add(bytes_read as u64).is_none() {
            return Err(libc::EOVERFLOW);
        }
        length += bytes_read as u64;
        let data = &buf[..bytes_read];
        // carry leftover tail bytes
        let mut all = std::mem::take(&mut tail);
        all.extend_from_slice(data);
        let n8 = all.len() / 8 * 8;
        let mut i = 0usize;
        while i + 8 <= n8 {
            let first = u32::from_be_bytes(all[i..i + 4].try_into().unwrap());
            let second = u32::from_be_bytes(all[i + 4..i + 8].try_into().unwrap());
            crc ^= first; // SWAP(first) on LE = be read; on BE SWAP=noop but data already BE
            crc = crctab[7][((crc >> 24) & 0xff) as usize]
                ^ crctab[6][((crc >> 16) & 0xff) as usize]
                ^ crctab[5][((crc >> 8) & 0xff) as usize]
                ^ crctab[4][(crc & 0xff) as usize]
                ^ crctab[3][((second >> 24) & 0xff) as usize]
                ^ crctab[2][((second >> 16) & 0xff) as usize]
                ^ crctab[1][((second >> 8) & 0xff) as usize]
                ^ crctab[0][(second & 0xff) as usize];
            i += 8;
        }
        for &b in &all[i..n8] {
            crc = (crc << 8) ^ crctab[0][(((crc >> 24) ^ b as u32) & 0xff) as usize];
        }
        tail = all[n8..].to_vec();
        if unsafe { libc::feof(fp) } != 0 {
            break;
        }
    }
    // finish remaining tail bytes
    for &b in &tail {
        crc = (crc << 8) ^ crctab[0][(((crc >> 24) ^ b as u32) & 0xff) as usize];
    }
    // SAFETY: ferror check.
    if unsafe { libc::ferror(fp) } != 0 {
        return Err(errno_val());
    }
    // fold length bytes
    let mut n = length;
    while n != 0 {
        crc = (crc << 8) ^ crctab[0][(((crc >> 24) ^ ((n & 0xff) as u32)) & 0xff) as usize];
        n >>= 8;
    }
    Ok((!crc, length))
}

// ---------- BSD / SysV sums (sum.c) ----------

fn bsd_sum_stream(fp: *mut libc::FILE) -> Result<(u32, u64), i32> {
    let mut checksum: u32 = 0;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        // SAFETY: fread.
        let n = unsafe { libc::fread(buf.as_mut_ptr() as *mut _, 1, buf.len(), fp) } as usize;
        for &b in &buf[..n] {
            checksum = (checksum >> 1) + ((checksum & 1) << 15);
            checksum = (checksum + b as u32) & 0xffff;
        }
        total = total.checked_add(n as u64).ok_or(libc::EOVERFLOW)?;
        if n < buf.len() {
            // SAFETY: ferror.
            if unsafe { libc::ferror(fp) } != 0 {
                return Err(errno_val());
            }
            break;
        }
    }
    Ok((checksum, total))
}

fn sysv_sum_stream(fp: *mut libc::FILE) -> Result<(u32, u64), i32> {
    let mut s: u32 = 0;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        // SAFETY: fread.
        let n = unsafe { libc::fread(buf.as_mut_ptr() as *mut _, 1, buf.len(), fp) } as usize;
        for &b in &buf[..n] {
            s = s.wrapping_add(b as u32);
        }
        total = total.checked_add(n as u64).ok_or(libc::EOVERFLOW)?;
        if n < buf.len() {
            // SAFETY: ferror.
            if unsafe { libc::ferror(fp) } != 0 {
                return Err(errno_val());
            }
            break;
        }
    }
    let r = (s & 0xffff) + (s >> 16);
    let checksum = (r & 0xffff) + (r >> 16);
    Ok((checksum, total))
}

// ---------- SHA-1 ----------

struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buf: [0; 64],
            buflen: 0,
            total: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let b = self.buf;
                self.compress(&b);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finish(mut self) -> [u8; 20] {
        let bit_len = self.total.wrapping_mul(8);
        let mut tail = Vec::new();
        tail.extend_from_slice(&self.buf[..self.buflen]);
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in tail.chunks_exact(64) {
            self.compress(chunk);
        }
        let mut out = [0u8; 20];
        for (i, &h) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
        }
        out
    }
}

// ---------- SHA-256 / SHA-224 ----------

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new(sha224: bool) -> Self {
        Self {
            h: if sha224 {
                [
                    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511,
                    0x64f98fa7, 0xbefa4fa4,
                ]
            } else {
                [
                    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                    0x1f83d9ab, 0x5be0cd19,
                ]
            },
            buf: [0; 64],
            buflen: 0,
            total: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for (&wi, &ki) in w.iter().zip(SHA256_K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let b = self.buf;
                self.compress(&b);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finish(mut self, out_len: usize) -> Vec<u8> {
        let bit_len = self.total.wrapping_mul(8);
        let mut tail = Vec::new();
        tail.extend_from_slice(&self.buf[..self.buflen]);
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in tail.chunks_exact(64) {
            self.compress(chunk);
        }
        let mut out = Vec::with_capacity(out_len);
        for &h in self.h.iter() {
            if out.len() + 4 <= out_len {
                out.extend_from_slice(&h.to_be_bytes());
            }
        }
        out.truncate(out_len);
        out
    }
}

// ---------- SHA-512 / SHA-384 ----------

struct Sha512 {
    h: [u64; 8],
    buf: [u8; 128],
    buflen: usize,
    total: u64,
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

impl Sha512 {
    fn new(sha384: bool) -> Self {
        Self {
            h: if sha384 {
                [
                    0xcbbb9d5dc1059ed8,
                    0x629a292a367cd507,
                    0x9159015a3070dd17,
                    0x152fecd8f70e5939,
                    0x67332667ffc00b31,
                    0x8eb44a8768581511,
                    0xdb0c2e0d64f98fa7,
                    0x47b5481dbefa4fa4,
                ]
            } else {
                [
                    0x6a09e667f3bcc908,
                    0xbb67ae8584caa73b,
                    0x3c6ef372fe94f82b,
                    0xa54ff53a5f1d36f1,
                    0x510e527fade682d1,
                    0x9b05688c2b3e6c1f,
                    0x1f83d9abfb41bd6b,
                    0x5be0cd19137e2179,
                ]
            },
            buf: [0; 128],
            buflen: 0,
            total: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for (&wi, &ki) in w.iter().zip(SHA512_K.iter()) {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (128 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 128 {
                let b = self.buf;
                self.compress(&b);
                self.buflen = 0;
            }
        }
        while data.len() >= 128 {
            self.compress(&data[..128]);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finish(mut self, out_len: usize) -> Vec<u8> {
        let bit_len = self.total.wrapping_mul(8);
        let mut tail = Vec::new();
        tail.extend_from_slice(&self.buf[..self.buflen]);
        tail.push(0x80);
        while tail.len() % 128 != 112 {
            tail.push(0);
        }
        tail.extend_from_slice(&(bit_len as u128).to_be_bytes());
        for chunk in tail.chunks_exact(128) {
            self.compress(chunk);
        }
        let mut out = Vec::with_capacity(out_len);
        for &h in self.h.iter() {
            if out.len() + 8 <= out_len {
                out.extend_from_slice(&h.to_be_bytes());
            }
        }
        out.truncate(out_len);
        out
    }
}

// ---------- SM3 ----------

struct Sm3 {
    h: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

impl Sm3 {
    fn new() -> Self {
        Self {
            h: [
                0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d,
                0xb0fb0e4e,
            ],
            buf: [0; 64],
            buflen: 0,
            total: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 68];
        let mut w1 = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for j in 16..68 {
            let p1 = |x: u32| x ^ x.rotate_left(15) ^ x.rotate_left(23);
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }
        for j in 0..64 {
            w1[j] = w[j] ^ w[j + 4];
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (
            self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7],
        );
        for j in 0..64 {
            let tj: u32 = if j < 16 { 0x79cc4519 } else { 0x7a879d8a };
            let ss1 = (a
                .rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(tj.rotate_left((j % 32) as u32)))
            .rotate_left(7);
            let ss2 = ss1 ^ a.rotate_left(12);
            let tt1 = if j < 16 {
                (a ^ b ^ c)
                    .wrapping_add(d)
                    .wrapping_add(ss2)
                    .wrapping_add(w1[j])
            } else {
                ((a & b) | (a & c) | (b & c))
                    .wrapping_add(d)
                    .wrapping_add(ss2)
                    .wrapping_add(w1[j])
            };
            let tt2 = if j < 16 {
                (e ^ f ^ g)
                    .wrapping_add(hh)
                    .wrapping_add(ss1)
                    .wrapping_add(w[j])
            } else {
                ((e & f) | ((!e) & g))
                    .wrapping_add(hh)
                    .wrapping_add(ss1)
                    .wrapping_add(w[j])
            };
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            hh = g;
            g = f.rotate_left(19);
            f = e;
            e = tt2 ^ tt2.rotate_left(9) ^ tt2.rotate_left(17);
        }
        self.h[0] ^= a;
        self.h[1] ^= b;
        self.h[2] ^= c;
        self.h[3] ^= d;
        self.h[4] ^= e;
        self.h[5] ^= f;
        self.h[6] ^= g;
        self.h[7] ^= hh;
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let b = self.buf;
                self.compress(&b);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        let mut tail = Vec::new();
        tail.extend_from_slice(&self.buf[..self.buflen]);
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in tail.chunks_exact(64) {
            self.compress(chunk);
        }
        let mut out = [0u8; 32];
        for (i, &h) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
        }
        out
    }
}

// ---------- BLAKE2b (unkeyed, variable outbytes 1..=64) ----------

const B2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const B2B_SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    buflen: usize,
    t: [u64; 2], // byte counter
    outbytes: usize,
}

impl Blake2b {
    fn new(outbytes: usize) -> Self {
        // parameter block: digest_length, key_length=0, fanout=1, depth=1
        let mut h = B2B_IV;
        let param: [u8; 64] = {
            let mut p = [0u8; 64];
            p[0] = outbytes as u8;
            p[1] = 0; // key length
            p[2] = 1; // fanout
            p[3] = 1; // depth
            p
        };
        for i in 0..8 {
            h[i] ^= u64::from_le_bytes(param[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Self {
            h,
            buf: [0; 128],
            buflen: 0,
            t: [0, 0],
            outbytes,
        }
    }
    fn compress(&mut self, block: &[u8], last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&B2B_IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        if last {
            v[14] = !v[14];
        }
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        for s in B2B_SIGMA.iter() {
            g(&mut v, 0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
            g(&mut v, 1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
            g(&mut v, 2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
            g(&mut v, 3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
            g(&mut v, 0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
            g(&mut v, 1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
            g(&mut v, 2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
            g(&mut v, 3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
    fn t_add(&mut self, n: u64) {
        let lo = self.t[0].wrapping_add(n);
        self.t[1] = self.t[1].wrapping_add(u64::from(lo < self.t[0]));
        self.t[0] = lo;
    }
    fn update(&mut self, mut data: &[u8]) {
        // blake2b_update: fill partial block, compress full blocks
        // (last=false), keep <128 bytes buffered.
        if self.buflen > 0 {
            let fill = 128 - self.buflen;
            let take = fill.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 128 {
                self.t_add(128);
                let b = self.buf;
                self.compress(&b, false);
                self.buflen = 0;
            }
        }
        while data.len() > 128 {
            let b: &[u8; 128] = data[..128].try_into().unwrap();
            self.t_add(128);
            self.compress(b, false);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finish(mut self) -> Vec<u8> {
        // blake2b_final: count buffered bytes, set last-block flag,
        // zero-pad to 128 and compress.
        self.t_add(self.buflen as u64);
        for i in self.buflen..128 {
            self.buf[i] = 0;
        }
        let b = self.buf;
        self.compress(&b, true);
        let mut out = Vec::with_capacity(self.outbytes);
        for &h in self.h.iter() {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.truncate(self.outbytes);
        out
    }
}

// ==================================================================
// digest.c — HASH_ALGO_CKSUM framework
// ==================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Algo {
    Bsd,
    Sysv,
    Crc,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Blake2b,
    Sm3,
}

const ALGO_ARGS: &[&[u8]] = &[
    b"bsd", b"sysv", b"crc", b"md5", b"sha1", b"sha224", b"sha256", b"sha384", b"sha512",
    b"blake2b", b"sm3",
];
const ALGO_TAGS: &[&[u8]] = &[
    b"BSD", b"SYSV", b"CRC", b"MD5", b"SHA1", b"SHA224", b"SHA256", b"SHA384", b"SHA512",
    b"BLAKE2b", b"SM3",
];
const ALGO_BITS: &[u32] = &[16, 16, 32, 128, 160, 224, 256, 384, 512, 512, 256];
const ALGO_LIST: &[Algo] = &[
    Algo::Bsd,
    Algo::Sysv,
    Algo::Crc,
    Algo::Md5,
    Algo::Sha1,
    Algo::Sha224,
    Algo::Sha256,
    Algo::Sha384,
    Algo::Sha512,
    Algo::Blake2b,
    Algo::Sm3,
];

const BLAKE2B_MAX_LEN: usize = 64;

const IGNORE_MISSING_OPTION: i32 = 2001;
const STATUS_OPTION: i32 = 2000;
const QUIET_OPTION: i32 = 2002;
const STRICT_OPTION: i32 = 2003;
const TAG_OPTION: i32 = 2004;
const UNTAG_OPTION: i32 = 2005;
const DEBUG_PROGRAM_OPTION: i32 = 2006;
const RAW_OPTION: i32 = 2007;
const BASE64_OPTION: i32 = 2008;
const ALGO_OPTION: i32 = b'a' as i32;
const LEN_OPTION: i32 = b'l' as i32;

struct Dig {
    prog: Vec<u8>,
    status_only: bool,
    warn: bool,
    ignore_missing: bool,
    quiet: bool,
    strict: bool,
    bsd_reversed: std::cell::Cell<i32>,
    have_read_stdin: std::cell::Cell<bool>,
    // cksum-specific mutable globals
    cksum_algorithm: std::cell::Cell<Algo>,
    algorithm_specified: bool,
    digest_length: std::cell::Cell<u32>, // bits; 0 = unset pre-resolution
    digest_hex_bytes: std::cell::Cell<usize>,
    base64_digest: bool,
    cksum_debug: bool,
    debug_printed: std::cell::Cell<bool>,
}

impl Dig {
    fn algo(&self) -> Algo {
        self.cksum_algorithm.get()
    }
    fn tag(&self) -> &'static [u8] {
        ALGO_TAGS[self.algo() as usize]
    }
    fn bits(&self) -> u32 {
        ALGO_BITS[self.algo() as usize]
    }
}

// ---------- base64 (gnulib base64.c, standard alphabet + padding) ----------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63]);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[(n >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[n as usize & 63]
        } else {
            b'='
        });
    }
    out
}

fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

fn base64_length(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// error(0, err, "%s", msg): non-fatal diagnostic.
fn error0(d: &Dig, err: i32, msg: &[u8]) {
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    if err != 0 {
        m.extend_from_slice(b": ");
        m.extend_from_slice(&errno_str(err));
    }
    m.push(b'\n');
    stderr_write(&m);
}

// ---------- output functions ----------

/// human_readable(length, ceiling, 1, bs): ceiling block count.
fn block_count(length: u64, bs: u64) -> u64 {
    length.div_ceil(bs)
}

fn output_bsd(_d: &Dig, file: &[u8], digest: &[u8], raw: bool, delim: u8, args: bool, length: u64) {
    if raw {
        // SWAP(u16) of native u32 digest → big-endian 16 bits
        let v = u32::from_ne_bytes(digest[..4].try_into().unwrap()) as u16;
        stdout_write(&v.to_be_bytes());
        return;
    }
    let sum = i32::from_ne_bytes(digest[..4].try_into().unwrap());
    let mut out = format!("{:05} {:5}", sum, block_count(length, 1024)).into_bytes();
    if args {
        out.push(b' ');
        out.extend_from_slice(file);
    }
    out.push(delim);
    stdout_write(&out);
}

fn output_sysv(d: &Dig, file: &[u8], digest: &[u8], raw: bool, delim: u8, args: bool, length: u64) {
    let _ = d;
    if raw {
        let v = u32::from_ne_bytes(digest[..4].try_into().unwrap()) as u16;
        stdout_write(&v.to_be_bytes());
        return;
    }
    let sum = i32::from_ne_bytes(digest[..4].try_into().unwrap());
    let mut out = format!("{} {}", sum, block_count(length, 512)).into_bytes();
    if args {
        out.push(b' ');
        out.extend_from_slice(file);
    }
    out.push(delim);
    stdout_write(&out);
}

fn output_crc(d: &Dig, file: &[u8], digest: &[u8], raw: bool, delim: u8, args: bool, length: u64) {
    let _ = d;
    if raw {
        let v = u32::from_ne_bytes(digest[..4].try_into().unwrap());
        stdout_write(&v.to_be_bytes());
        return;
    }
    let crc = u32::from_ne_bytes(digest[..4].try_into().unwrap());
    let mut out = format!("{} {}", crc, length).into_bytes();
    if args {
        out.push(b' ');
        out.extend_from_slice(file);
    }
    out.push(delim);
    stdout_write(&out);
}

/// output_file for digest algorithms (md5..sm3).
#[allow(clippy::too_many_arguments)]
fn output_file(
    d: &Dig,
    file: &[u8],
    binary_file: i32,
    digest: &[u8],
    raw: bool,
    tagged: bool,
    delim: u8,
    _args: bool,
    _length: u64,
) {
    if raw {
        stdout_write(&digest[..d.digest_length.get() as usize / 8]);
        return;
    }
    let needs_escape = delim == b'\n' && problematic_chars(file);
    if needs_escape {
        stdout_write(b"\\");
    }
    if tagged {
        stdout_write(d.tag());
        if d.algo() == Algo::Blake2b && d.digest_length.get() < 512 {
            let mut s = b"-".to_vec();
            s.extend_from_slice(d.digest_length.get().to_string().as_bytes());
            stdout_write(&s);
        }
        stdout_write(b" (");
        print_filename(file, needs_escape);
        stdout_write(b") = ");
    }
    if d.base64_digest {
        let b64 = base64_encode(&digest[..d.digest_length.get() as usize / 8]);
        stdout_write(&b64);
    } else {
        let mut hex = Vec::with_capacity(d.digest_hex_bytes.get());
        for &b in &digest[..d.digest_hex_bytes.get() / 2] {
            hex.push(b"0123456789abcdef"[(b >> 4) as usize]);
            hex.push(b"0123456789abcdef"[(b & 0xf) as usize]);
        }
        stdout_write(&hex);
    }
    if !tagged {
        stdout_write(b" ");
        stdout_write(if binary_file != 0 { b"*" } else { b" " });
        print_filename(file, needs_escape);
    }
    stdout_write(&[delim]);
}

// ---------- digest_file dispatch ----------

/// Returns (digest_bytes, length). digest_bytes layout per algo:
/// bsd/sysv/crc → native-endian u32 (4 bytes); others → hash output.
fn digest_file(d: &Dig, filename: &[u8]) -> Result<(Vec<u8>, u64, bool), i32> {
    let is_stdin = filename == b"-";
    let fp: *mut libc::FILE = unsafe {
        if is_stdin {
            d.have_read_stdin.set(true);
            stdin
        } else {
            let c = c_str(filename);
            let f = libc::fopen(c.as_ptr(), b"r\0".as_ptr() as *const _);
            if f.is_null() {
                let e = errno_val();
                if d.ignore_missing && e == libc::ENOENT {
                    return Ok((Vec::new(), 0, true));
                }
                error0(d, e, &quotef(filename));
                return Err(e);
            }
            f
        }
    };

    let algo = d.algo();
    let result: Result<(Vec<u8>, u64, bool), i32> = (|| match algo {
        Algo::Bsd => {
            let (s, l) = bsd_sum_stream(fp)?;
            Ok((s.to_ne_bytes().to_vec(), l, false))
        }
        Algo::Sysv => {
            let (s, l) = sysv_sum_stream(fp)?;
            Ok((s.to_ne_bytes().to_vec(), l, false))
        }
        Algo::Crc => {
            if d.cksum_debug && !d.debug_printed.get() {
                d.debug_printed.set(true);
                let supported = std::arch::is_x86_feature_detected!("pclmulqdq")
                    && std::arch::is_x86_feature_detected!("avx");
                let mut m = d.prog.clone();
                m.extend_from_slice(b": ");
                m.extend_from_slice(if supported {
                    b"using pclmul hardware support\n"
                } else {
                    b"pclmul support not detected\n"
                });
                stderr_write(&m);
            }
            let (c, l) = crc_sum_stream(fp)?;
            Ok((c.to_ne_bytes().to_vec(), l, false))
        }
        Algo::Md5 => {
            let mut ctx = Md5Ctx::new();
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish().to_vec(), 0, false))
        }
        Algo::Sha1 => {
            let mut ctx = Sha1::new();
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish().to_vec(), 0, false))
        }
        Algo::Sha224 => {
            let mut ctx = Sha256::new(true);
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish(28), 0, false))
        }
        Algo::Sha256 => {
            let mut ctx = Sha256::new(false);
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish(32), 0, false))
        }
        Algo::Sha384 => {
            let mut ctx = Sha512::new(true);
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish(48), 0, false))
        }
        Algo::Sha512 => {
            let mut ctx = Sha512::new(false);
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish(64), 0, false))
        }
        Algo::Blake2b => {
            let mut ctx = Blake2b::new(d.digest_length.get() as usize / 8);
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish(), 0, false))
        }
        Algo::Sm3 => {
            let mut ctx = Sm3::new();
            fp_read_all(fp, |b| ctx.update(b))?;
            Ok((ctx.finish().to_vec(), 0, false))
        }
    })();

    // fclose/ferror semantics like digest_file.
    let mut err = match &result {
        Err(e) => *e,
        Ok(_) => 0,
    };
    if is_stdin {
        unsafe { libc::clearerr(fp) };
    } else if unsafe { libc::fclose(fp) } != 0 && err == 0 {
        err = errno_val();
    }
    if err != 0 {
        error0(d, err, &quotef(filename));
        return Err(err);
    }
    result
}

// ---------- check-mode line parsing (digest.c split_3, cksum variant) ----------

fn is_white(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn problematic_chars(s: &[u8]) -> bool {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    s[..end]
        .iter()
        .any(|&c| c == b'\\' || c == b'\n' || c == b'\r')
}

fn filename_unescape(s: &mut [u8], s_len: usize) -> Option<usize> {
    let mut dst = 0usize;
    let mut i = 0usize;
    while i < s_len {
        match s[i] {
            b'\\' => {
                if i == s_len - 1 {
                    return None;
                }
                i += 1;
                match s[i] {
                    b'n' => {
                        s[dst] = b'\n';
                        dst += 1;
                    }
                    b'r' => {
                        s[dst] = b'\r';
                        dst += 1;
                    }
                    b'\\' => {
                        s[dst] = b'\\';
                        dst += 1;
                    }
                    _ => return None,
                }
            }
            0 => return None,
            c => {
                s[dst] = c;
                dst += 1;
            }
        }
        i += 1;
    }
    if dst < s_len {
        s[dst] = 0;
    }
    Some(dst)
}

fn print_filename(file: &[u8], escape: bool) {
    if !escape {
        stdout_write(file);
        return;
    }
    let mut out = Vec::with_capacity(file.len());
    for &c in file {
        match c {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            _ => out.push(c),
        }
    }
    stdout_write(&out);
}

fn sat(s: &[u8], s_len: usize, i: usize) -> u8 {
    if i < s_len {
        s[i]
    } else {
        0
    }
}

/// valid_digits for cksum: hex (len==digest_hex_bytes) or base64.
fn valid_digits_cksum(d: &Dig, s: &[u8], off: usize, len: usize) -> bool {
    let digest_len = d.digest_length.get() as usize / 8;
    let hex_bytes = d.digest_hex_bytes.get();
    // base64 branch
    if len == base64_length(digest_len) {
        // GNU: padding count = digest_length(bits) % 3
        let n_base = len - (d.digest_length.get() as usize) % 3;
        for k in 0..n_base {
            if !is_base64(s[off + k]) {
                return false;
            }
        }
        for k in n_base..len {
            if s[off + k] != b'=' {
                return false;
            }
        }
        return s.get(off + len).copied().unwrap_or(0) == 0;
    }
    if len == hex_bytes {
        for k in 0..hex_bytes {
            if !is_xdigit(s[off + k]) {
                return false;
            }
        }
        return s.get(off + hex_bytes).copied().unwrap_or(0) == 0;
    }
    false
}

struct Split3 {
    digest_off: usize,
    d_len: usize,
    filename_off: usize,
    filename_len: usize,
}

/// bsd_split_3 for cksum (identical to md5's).
fn bsd_split_3_cksum(
    s: &mut [u8],
    s_len: usize,
    escaped_filename: bool,
    d: &Dig,
) -> Option<(usize, usize, usize)> {
    if s_len == 0 {
        return None;
    }
    let mut i = s_len - 1;
    while i != 0 && s[i] != b')' {
        i -= 1;
    }
    if s[i] != b')' {
        return None;
    }
    let mut name_len = i;
    if escaped_filename {
        name_len = filename_unescape(&mut s[..i], i)?;
    }
    s[i] = 0;
    i += 1;
    while i < s_len && is_white(s[i]) {
        i += 1;
    }
    if sat(s, s_len, i) != b'=' {
        return None;
    }
    i += 1;
    while i < s_len && is_white(s[i]) {
        i += 1;
    }
    if i > s_len {
        return None;
    }
    let d_len = s_len - i;
    if !valid_digits_cksum(d, s, i, d_len) {
        return None;
    }
    Some((i, d_len, name_len))
}

/// algorithm_from_tag: exact-match tag lookup; mutates s temporarily.
fn algorithm_from_tag(s: &mut [u8], s_len: usize) -> Option<usize> {
    // max_tag_len = 7 ("BLAKE2b"); tag chars: non-white, not '-', not '('
    let mut i = 0usize;
    while i <= 7
        && sat(s, s_len, i) != 0
        && !is_white(sat(s, s_len, i))
        && sat(s, s_len, i) != b'-'
        && sat(s, s_len, i) != b'('
    {
        i += 1;
    }
    if i > 7 {
        return None;
    }
    // terminate tag temporarily, exact-match against tags
    let sep = sat(s, s_len, i);
    let saved = if i < s.len() { s[i] } else { 0 };
    if i < s.len() {
        s[i] = 0;
    }
    let tag = &s[..i.min(s.len())];
    let found = ALGO_TAGS.iter().position(|&t| t == tag);
    if i < s.len() {
        s[i] = saved;
    }
    let _ = sep;
    found
}

/// xstrtoumax(s+i, base 0, valid_suffixes=NULL → any suffix allowed).
/// Returns (value, end_offset) on LONGINT_OK; None on invalid/overflow.
fn parse_length_spec(s: &[u8], s_len: usize, i: usize) -> Option<(u64, usize)> {
    let mut j = i;
    // strtoumax: skip leading isspace
    while j < s_len && matches!(s[j], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        j += 1;
    }
    let neg = if sat(s, s_len, j) == b'-' {
        j += 1;
        true
    } else {
        if sat(s, s_len, j) == b'+' {
            j += 1;
        }
        false
    };
    let mut base: u64 = 10;
    if sat(s, s_len, j) == b'0' {
        if matches!(sat(s, s_len, j + 1), b'x' | b'X') {
            base = 16;
            j += 2;
        } else {
            base = 8;
        }
    }
    let mut val: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    while j < s_len {
        let c = s[j];
        let dv = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' => (c - b'a' + 10) as u64,
            b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => break,
        };
        if dv >= base {
            break;
        }
        any = true;
        match val.checked_mul(base).and_then(|v| v.checked_add(dv)) {
            Some(v) => val = v,
            None => {
                overflow = true;
                val = u64::MAX;
            }
        }
        j += 1;
    }
    if !any || overflow {
        return None;
    }
    if neg {
        val = val.wrapping_neg();
    }
    Some((val, j))
}

/// split_3 for HASH_ALGO_CKSUM.
fn split_3_cksum(line: &mut [u8], s_len: usize, d: &Dig) -> Option<Split3> {
    let mut i = 0usize;
    while i < s_len && is_white(line[i]) {
        i += 1;
    }
    let mut escaped_filename = false;
    if sat(line, s_len, i) == b'\\' {
        i += 1;
        escaped_filename = true;
    }

    if !d.algorithm_specified {
        // Untagged check requires an algorithm tag; switch algo per line.
        let sub = &mut line[i..];
        let sub_len = s_len - i;
        let tag_idx = algorithm_from_tag(sub, sub_len)?;
        if tag_idx <= Algo::Crc as usize {
            return None; // BSD/SYSV/CRC tags unsupported in check
        }
        d.cksum_algorithm.set(ALGO_LIST[tag_idx]);
    }

    let algo_name_len = d.tag().len();
    if s_len - i >= algo_name_len && &line[i..i + algo_name_len] == d.tag() {
        i += algo_name_len;
        // Terminate tag, handle optional "-N" length / openssl "(" form.
        let length_specified = sat(line, s_len, i) == b'-';
        let openssl_format = sat(line, s_len, i) == b'(';
        let saved = line.get(i).copied().unwrap_or(0);
        if i < line.len() {
            line[i] = 0;
        }
        i += 1;
        // STREQ(algo_name, DIGEST_TYPE_STRING): tag text equals current
        // tag — true by construction here.
        if openssl_format {
            i -= 1;
            if i < line.len() {
                line[i] = saved;
            }
        }
        d.digest_length.set(d.bits());
        if length_specified {
            if let Some((length, end)) = parse_length_spec(line, s_len, i) {
                let dl = d.bits() as u64;
                if length > 0 && length <= dl && length % 8 == 0 {
                    i = end;
                    d.digest_length.set(length as u32);
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        d.digest_hex_bytes.set(d.digest_length.get() as usize / 4);
        if sat(line, s_len, i) == b' ' {
            i += 1;
        }
        if sat(line, s_len, i) == b'(' {
            i += 1;
            if let Some((digest_off, d_len, name_len)) =
                bsd_split_3_cksum(&mut line[i..], s_len - i, escaped_filename, d)
            {
                return Some(Split3 {
                    digest_off: i + digest_off,
                    d_len,
                    filename_off: i,
                    filename_len: name_len,
                });
            }
            return None;
        }
        return None;
    }

    // Untagged standard form.
    if s_len - i < 3 + usize::from(sat(line, s_len, i) == b'\\') {
        return None;
    }
    let digest_off = i;

    // blake2b: auto-determine hex length.
    if d.algo() == Algo::Blake2b {
        let mut hp = i;
        let mut hex_bytes = 0usize;
        while hp < s_len && is_xdigit(line[hp]) {
            hex_bytes += 1;
            hp += 1;
        }
        if hex_bytes < 2 || hex_bytes % 2 != 0 || hex_bytes > 128 {
            return None;
        }
        d.digest_hex_bytes.set(hex_bytes);
        d.digest_length.set((hex_bytes * 4) as u32);
    }

    while i < s_len && sat(line, s_len, i) != 0 && !is_white(line[i]) {
        i += 1;
    }
    if i == s_len {
        return None;
    }
    let d_len = i - digest_off;
    line[i] = 0;
    i += 1;

    if !valid_digits_cksum(d, line, digest_off, d_len) {
        return None;
    }

    if (s_len - i == 1) || !(sat(line, s_len, i) == b' ' || sat(line, s_len, i) == b'*') {
        if d.bsd_reversed.get() == 0 {
            return None;
        }
        d.bsd_reversed.set(1);
    } else if d.bsd_reversed.get() != 1 {
        d.bsd_reversed.set(0);
        i += 1; // consume mode char
    }

    let filename_off = i;
    let mut filename_len = 0usize;
    while filename_off + filename_len < s_len && line[filename_off + filename_len] != 0 {
        filename_len += 1;
    }
    if escaped_filename {
        let region = &mut line[filename_off..filename_off + filename_len];
        filename_len = filename_unescape(region, filename_len)?;
    }
    Some(Split3 {
        digest_off,
        d_len,
        filename_off,
        filename_len,
    })
}

/// hex_equal vs current digest_hex_bytes.
fn hex_equal_cksum(hex_digest: &[u8], bin_buffer: &[u8], hex_bytes: usize) -> bool {
    const BIN2HEX: &[u8; 16] = b"0123456789abcdef";
    for cnt in 0..hex_bytes / 2 {
        let h1 = hex_digest[2 * cnt].to_ascii_lowercase();
        let h2 = hex_digest[2 * cnt + 1].to_ascii_lowercase();
        if h1 != BIN2HEX[(bin_buffer[cnt] >> 4) as usize]
            || h2 != BIN2HEX[(bin_buffer[cnt] & 0xf) as usize]
        {
            return false;
        }
    }
    true
}

/// b64_equal: memcmp(b64_digest, base64(bin_buffer[..n]), n+1)==0.
/// d_len already equals BASE64_LENGTH(n) via valid_digits.
fn b64_equal_cksum(b64_digest: &[u8], bin_buffer: &[u8], d: &Dig) -> bool {
    let n = d.digest_length.get() as usize / 8;
    let enc = base64_encode(&bin_buffer[..n]);
    b64_digest == enc.as_slice()
}

// ---------- digest_check (cksum variant) ----------

fn misformatted_line_cksum(d: &Dig, checkfile_name: &[u8], line_number: u64) {
    // "%s: %"PRIuMAX": improperly formatted %s checksum line"
    // with DIGEST_TYPE_STRING = current algorithm tag.
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    m.extend_from_slice(&quotef(checkfile_name));
    m.extend_from_slice(b": ");
    m.extend_from_slice(&line_number.to_string().into_bytes());
    m.extend_from_slice(b": improperly formatted ");
    m.extend_from_slice(d.tag());
    m.extend_from_slice(b" checksum line\n");
    stderr_write(&m);
}

fn summary_warning_cksum(d: &Dig, n: u64, kind: WarnKind) {
    let (one, many) = match kind {
        WarnKind::Misformatted => (
            "WARNING: 1 line is improperly formatted\n",
            "WARNING: %N lines are improperly formatted\n",
        ),
        WarnKind::OpenFailures => (
            "WARNING: 1 listed file could not be read\n",
            "WARNING: %N listed files could not be read\n",
        ),
        WarnKind::Mismatched => (
            "WARNING: 1 computed checksum did NOT match\n",
            "WARNING: %N computed checksums did NOT match\n",
        ),
    };
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    if n == 1 {
        m.extend_from_slice(one.as_bytes());
    } else {
        m.extend_from_slice(many.replace("%N", &n.to_string()).as_bytes());
    }
    stderr_write(&m);
}

fn digest_check_cksum(d: &Dig, checkfile_name: &[u8]) -> bool {
    let is_stdin = checkfile_name == b"-";
    let stdin_name;
    let checkfile_name: &[u8] = if is_stdin {
        stdin_name = b"standard input".to_vec();
        d.have_read_stdin.set(true);
        &stdin_name
    } else {
        checkfile_name
    };

    let fp: *mut libc::FILE = unsafe {
        if is_stdin {
            stdin
        } else {
            let c = c_str(checkfile_name);
            let f = libc::fopen(c.as_ptr(), b"r\0".as_ptr() as *const _);
            if f.is_null() {
                let e = errno_val();
                error0(d, e, &quotef(checkfile_name));
                return false;
            }
            f
        }
    };

    let mut n_misformatted: u64 = 0;
    let mut n_mismatched: u64 = 0;
    let mut n_open_failures: u64 = 0;
    let mut properly_formatted = false;
    let mut matched_checksums = false;
    let mut line_number: u64 = 0;

    let mut line: *mut libc::c_char = std::ptr::null_mut();
    let mut line_cap: usize = 0;

    loop {
        line_number += 1;
        if line_number == u64::MAX {
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": too many checksum lines\n");
            stderr_write(&m);
            std::process::exit(1);
        }
        // SAFETY: getline.
        let line_length = unsafe { libc::getline(&mut line, &mut line_cap, fp) };
        if line_length <= 0 {
            break;
        }
        let llen = line_length as usize;
        let mut buf = vec![0u8; llen + 1];
        // SAFETY: line holds llen bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(line as *const u8, buf.as_mut_ptr(), llen);
        }
        let mut l = llen;
        if buf[0] == b'#' {
            continue;
        }
        if l > 0 && buf[l - 1] == b'\n' {
            l -= 1;
        }
        if l > 0 && buf[l - 1] == b'\r' {
            l -= 1;
        }
        if l == 0 {
            continue;
        }
        buf[l] = 0;

        let sp = match split_3_cksum(&mut buf, l, d) {
            Some(x) => x,
            None => {
                n_misformatted += 1;
                if d.warn {
                    misformatted_line_cksum(d, checkfile_name, line_number);
                }
                continue;
            }
        };

        let filename = buf[sp.filename_off..sp.filename_off + sp.filename_len].to_vec();
        if is_stdin && filename == b"-" {
            n_misformatted += 1;
            if d.warn {
                misformatted_line_cksum(d, checkfile_name, line_number);
            }
            continue;
        }

        properly_formatted = true;

        let (bin_result, _length, missing) = match digest_file(d, &filename) {
            Ok(v) => v,
            Err(_) => {
                n_open_failures += 1;
                if !d.status_only {
                    let needs_escape = problematic_chars(&filename);
                    if needs_escape {
                        stdout_write(b"\\");
                    }
                    print_filename(&filename, needs_escape);
                    stdout_write(b": FAILED open or read\n");
                }
                continue;
            }
        };

        if d.ignore_missing && missing {
            continue;
        }

        let hex_bytes = d.digest_hex_bytes.get();
        let digest_hex = &buf[sp.digest_off..sp.digest_off + sp.d_len];
        let match_ok = if sp.d_len < hex_bytes {
            b64_equal_cksum(digest_hex, &bin_result, d)
        } else if sp.d_len == hex_bytes {
            hex_equal_cksum(digest_hex, &bin_result, hex_bytes)
        } else {
            false
        };
        if match_ok {
            matched_checksums = true;
        } else {
            n_mismatched += 1;
        }

        if !d.status_only && (!match_ok || !d.quiet) {
            let needs_escape = problematic_chars(&filename);
            if needs_escape {
                stdout_write(b"\\");
            }
            print_filename(&filename, needs_escape);
            if !match_ok {
                stdout_write(b": FAILED\n");
            } else {
                stdout_write(b": OK\n");
            }
        }
    }

    // SAFETY: ferror/fclose/free.
    let f_err = unsafe { libc::ferror(fp) } != 0;
    let mut err: i32 = if f_err { 0 } else { -1 };
    if is_stdin {
        unsafe { libc::clearerr(fp) };
    } else if unsafe { libc::fclose(fp) } != 0 && err < 0 {
        err = errno_val();
    }
    unsafe { libc::free(line as *mut _) };

    if err >= 0 {
        if err != 0 {
            error0(d, err, &quotef(checkfile_name));
        } else {
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": read error\n");
            stderr_write(&m);
        }
        return false;
    }

    if !properly_formatted {
        let mut m = d.prog.clone();
        m.extend_from_slice(b": ");
        m.extend_from_slice(&quotef(checkfile_name));
        m.extend_from_slice(b": no properly formatted checksum lines found\n");
        stderr_write(&m);
    } else if !d.status_only {
        if n_misformatted != 0 {
            summary_warning_cksum(d, n_misformatted, WarnKind::Misformatted);
        }
        if n_open_failures != 0 {
            summary_warning_cksum(d, n_open_failures, WarnKind::OpenFailures);
        }
        if n_mismatched != 0 {
            summary_warning_cksum(d, n_mismatched, WarnKind::Mismatched);
        }
        if d.ignore_missing && !matched_checksums {
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": no file was verified\n");
            stderr_write(&m);
        }
    }

    properly_formatted
        && matched_checksums
        && n_mismatched == 0
        && n_open_failures == 0
        && (!d.strict || n_misformatted == 0)
}

enum WarnKind {
    Misformatted,
    OpenFailures,
    Mismatched,
}

// ==================================================================
// cksum.c main() — option parsing + dispatch
// ==================================================================

const CKSUM_HELP: &str = r#"Usage: %s [OPTION]... [FILE]...
Print or verify checksums.
By default use the 32 bit CRC algorithm.

With no FILE, or when FILE is -, read standard input.

Mandatory arguments to long options are mandatory for short options too.
  -a, --algorithm=TYPE  select the digest type to use.  See DIGEST below.
      --base64          emit base64-encoded digests, not hexadecimal
  -c, --check           read checksums from the FILEs and check them
  -l, --length=BITS     digest length in bits; must not exceed the max for
                          the blake2 algorithm and must be a multiple of 8
      --raw             emit a raw binary digest, not hexadecimal
      --tag             create a BSD-style checksum (the default)
      --untagged        create a reversed style checksum, without digest type
  -z, --zero            end each output line with NUL, not newline,
                          and disable file name escaping

The following five options are useful only when verifying checksums:
      --ignore-missing  don't fail or report status for missing files
      --quiet           don't print OK for each successfully verified file
      --status          don't output anything, status code shows success
      --strict          exit non-zero for improperly formatted checksum lines
  -w, --warn            warn about improperly formatted checksum lines

      --debug           indicate which implementation used
      --help        display this help and exit
      --version     output version information and exit

DIGEST determines the digest algorithm and default output format:
  sysv      (equivalent to sum -s)
  bsd       (equivalent to sum -r)
  crc       (equivalent to cksum)
  md5       (equivalent to md5sum)
  sha1      (equivalent to sha1sum)
  sha224    (equivalent to sha224sum)
  sha256    (equivalent to sha256sum)
  sha384    (equivalent to sha384sum)
  sha512    (equivalent to sha512sum)
  blake2b   (equivalent to b2sum)
  sm3       (only available through cksum)

When checking, the input should be a former output of this program,
or equivalent standalone program.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/cksum>
or available locally via: info '(coreutils) cksum invocation'
"#;

const CKSUM_VERSION: &str = "cksum (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by Pádraig Brady and Q. Frank Xia.\n";

const TRANSLATION_BUGS: &[u8] =
    b"Report any translation bugs to <https://translationproject.org/team/>\n";

fn usage_success(prog: &[u8]) -> ! {
    let mut out = Vec::new();
    let mut rest = CKSUM_HELP.as_bytes();
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(prog);
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nFull documentation";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(TRANSLATION_BUGS);
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(TRANSLATION_BUGS);
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

fn usage_fail_msg(prog: &[u8], msg: &[u8]) -> ! {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
    let mut t = b"Try '".to_vec();
    t.extend_from_slice(prog);
    t.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&t);
    std::process::exit(1);
}

/// error(EXIT_FAILURE, 0, msg) — no Try line.
fn fail_msg(prog: &[u8], msg: &[u8]) -> ! {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
    std::process::exit(1);
}

struct LongOpt {
    name: &'static [u8],
    code: i32,
}

// Order matches digest.c long_options[] for HASH_ALGO_CKSUM.
const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"check",
        code: b'c' as i32,
    },
    LongOpt {
        name: b"ignore-missing",
        code: IGNORE_MISSING_OPTION,
    },
    LongOpt {
        name: b"quiet",
        code: QUIET_OPTION,
    },
    LongOpt {
        name: b"status",
        code: STATUS_OPTION,
    },
    LongOpt {
        name: b"warn",
        code: b'w' as i32,
    },
    LongOpt {
        name: b"strict",
        code: STRICT_OPTION,
    },
    LongOpt {
        name: b"tag",
        code: TAG_OPTION,
    },
    LongOpt {
        name: b"zero",
        code: b'z' as i32,
    },
    LongOpt {
        name: b"algorithm",
        code: ALGO_OPTION,
    },
    LongOpt {
        name: b"length",
        code: LEN_OPTION,
    },
    LongOpt {
        name: b"base64",
        code: BASE64_OPTION,
    },
    LongOpt {
        name: b"debug",
        code: DEBUG_PROGRAM_OPTION,
    },
    LongOpt {
        name: b"raw",
        code: RAW_OPTION,
    },
    LongOpt {
        name: b"untagged",
        code: UNTAG_OPTION,
    },
    LongOpt {
        name: b"binary",
        code: b'b' as i32,
    },
    LongOpt {
        name: b"text",
        code: b't' as i32,
    },
    LongOpt {
        name: b"help",
        code: -2,
    },
    LongOpt {
        name: b"version",
        code: -3,
    },
];

/// argmatch_exact for --algorithm: exact match only.
fn algo_from_arg(prog: &[u8], arg: &[u8]) -> Algo {
    if let Some(i) = ALGO_ARGS.iter().position(|&a| a == arg) {
        return ALGO_LIST[i];
    }
    // argmatch_die: "invalid argument ‘x’ for ‘--algorithm’"
    // "Valid arguments are:" + "  - ‘name’" list + Try, exit 1.
    let mut m = prog.to_vec();
    m.extend_from_slice(b": invalid argument ");
    m.extend_from_slice(&quote_locale(arg));
    m.extend_from_slice(b" for ");
    m.extend_from_slice(&quote_locale(b"--algorithm"));
    m.push(b'\n');
    stderr_write(&m);
    stderr_write(b"Valid arguments are:\n");
    for a in ALGO_ARGS {
        let mut l = b"  - ".to_vec();
        l.extend_from_slice(&quote_locale(a));
        l.push(b'\n');
        stderr_write(&l);
    }
    let mut t = b"Try '".to_vec();
    t.extend_from_slice(prog);
    t.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&t);
    std::process::exit(1);
}

/// xdectoumax(optarg, 0, UINTMAX_MAX, "", "invalid length", 0):
/// base-10 digits only; fatal "invalid length: ‘arg’" on error.
fn parse_digest_length(prog: &[u8], arg: &[u8]) -> u64 {
    // strtoumax base 10 semantics via xstrtol: skip isspace, sign, digits.
    let mut j = 0usize;
    while j < arg.len() && matches!(arg[j], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        j += 1;
    }
    // xstrtol: unsigned types reject a leading '-' after isspace.
    if j < arg.len() && arg[j] == b'-' {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": invalid length: ");
        m.extend_from_slice(&quote_locale(arg));
        m.push(b'\n');
        stderr_write(&m);
        std::process::exit(1);
    }
    if j < arg.len() && arg[j] == b'+' {
        j += 1;
    }
    let ds = j;
    let mut val: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    while j < arg.len() && arg[j].is_ascii_digit() {
        any = true;
        let dv = (arg[j] - b'0') as u64;
        match val.checked_mul(10).and_then(|v| v.checked_add(dv)) {
            Some(v) => val = v,
            None => {
                overflow = true;
                val = u64::MAX;
            }
        }
        j += 1;
    }
    // valid_suffixes="" → trailing junk is LONGINT_INVALID_SUFFIX
    // (no errno); pure overflow is LONGINT_OVERFLOW (ERANGE diagnostic).
    if !any || j != arg.len() || overflow {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": invalid length: ");
        m.extend_from_slice(&quote_locale(arg));
        if overflow && j == arg.len() {
            m.extend_from_slice(b": ");
            m.extend_from_slice(&errno_str(libc::EOVERFLOW));
        }
        m.push(b'\n');
        stderr_write(&m);
        std::process::exit(1);
    }
    let _ = ds;
    val
}

/// cksum(1) entry point.
pub fn cksum_run(prog: &[u8], args: &[Vec<u8>]) -> ! {
    let mut o = OptState {
        do_check: false,
        status_only: false,
        warn: false,
        ignore_missing: false,
        quiet: false,
        strict: false,
        binary: -1,
        prefix_tag: true, // cksum default: tagged output
        digest_delim: b'\n',
    };
    let mut algo = Algo::Crc;
    let mut algorithm_specified = false;
    let mut digest_length_str: Vec<u8> = Vec::new();
    let mut digest_length: u64 = 0;
    let mut base64_digest = false;
    let mut raw_digest = false;
    let mut cksum_debug = false;

    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut options = true;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].clone();
        if options && a == b"--" {
            options = false;
        } else if options && a.len() > 2 && a[0] == b'-' && a[1] == b'-' {
            let body = &a[2..];
            let eq = body.iter().position(|&b| b == b'=');
            let (name, inline_arg) = match eq {
                Some(p) => (&body[..p], Some(&body[p + 1..])),
                None => (body, None),
            };
            if name.is_empty() {
                usage_fail_msg(prog, b"unrecognized option '--'");
            }
            // unique-prefix + glibc equivalence
            let code: i32 = if let Some(o) = LONGOPTS.iter().find(|o| o.name == name) {
                o.code
            } else {
                let matches: Vec<&LongOpt> = LONGOPTS
                    .iter()
                    .filter(|o| o.name.len() > name.len() && o.name.starts_with(name))
                    .collect();
                if !matches.is_empty() && matches.iter().all(|m| m.code == matches[0].code) {
                    matches[0].code
                } else if matches.len() > 1 {
                    let mut msg = b"option '--".to_vec();
                    msg.extend_from_slice(body);
                    msg.extend_from_slice(b"' is ambiguous; possibilities:");
                    for m in &matches {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(m.name);
                        msg.push(b'\'');
                    }
                    usage_fail_msg(prog, &msg);
                } else {
                    let mut msg = b"unrecognized option '--".to_vec();
                    msg.extend_from_slice(body);
                    msg.push(b'\'');
                    usage_fail_msg(prog, &msg);
                }
            };
            let takes_arg = code == ALGO_OPTION || code == LEN_OPTION;
            let optarg: Option<&[u8]> = if takes_arg {
                match inline_arg {
                    Some(v) => Some(v),
                    None => {
                        i += 1;
                        if i >= args.len() {
                            // "option '--x' requires an argument"
                            let canon = LONGOPTS
                                .iter()
                                .find(|o| o.code == code)
                                .map(|o| o.name)
                                .unwrap_or(name);
                            let mut msg = b"option '--".to_vec();
                            msg.extend_from_slice(canon);
                            msg.extend_from_slice(b"' requires an argument");
                            usage_fail_msg(prog, &msg);
                        }
                        Some(&args[i])
                    }
                }
            } else {
                if inline_arg.is_some() {
                    let canon = LONGOPTS
                        .iter()
                        .find(|o| o.code == code)
                        .map(|o| o.name)
                        .unwrap_or(name);
                    let mut msg = b"option '--".to_vec();
                    msg.extend_from_slice(canon);
                    msg.extend_from_slice(b"' doesn't allow an argument");
                    usage_fail_msg(prog, &msg);
                }
                None
            };
            apply_cksum_opt(
                code,
                optarg,
                &mut o,
                &mut algo,
                &mut algorithm_specified,
                &mut digest_length_str,
                &mut digest_length,
                &mut base64_digest,
                &mut raw_digest,
                &mut cksum_debug,
                prog,
            );
        } else if options && a.len() > 1 && a[0] == b'-' {
            let mut j = 1usize;
            while j < a.len() {
                let c = a[j];
                match c {
                    b'a' | b'l' => {
                        // required arg: rest of element or next argv
                        let optarg: Vec<u8> = if j + 1 < a.len() {
                            a[j + 1..].to_vec()
                        } else {
                            i += 1;
                            if i >= args.len() {
                                let mut msg = b"option requires an argument -- '".to_vec();
                                msg.push(c);
                                msg.push(b'\'');
                                usage_fail_msg(prog, &msg);
                            }
                            args[i].clone()
                        };
                        apply_cksum_opt(
                            c as i32,
                            Some(&optarg),
                            &mut o,
                            &mut algo,
                            &mut algorithm_specified,
                            &mut digest_length_str,
                            &mut digest_length,
                            &mut base64_digest,
                            &mut raw_digest,
                            &mut cksum_debug,
                            prog,
                        );
                        j = a.len();
                    }
                    b'b' | b'c' | b't' | b'w' | b'z' => {
                        apply_cksum_opt(
                            c as i32,
                            None,
                            &mut o,
                            &mut algo,
                            &mut algorithm_specified,
                            &mut digest_length_str,
                            &mut digest_length,
                            &mut base64_digest,
                            &mut raw_digest,
                            &mut cksum_debug,
                            prog,
                        );
                        j += 1;
                    }
                    _ => {
                        let mut m = prog.to_vec();
                        m.extend_from_slice(b": invalid option -- '");
                        m.push(c);
                        m.extend_from_slice(b"'\n");
                        stderr_write(&m);
                        let mut t = b"Try '".to_vec();
                        t.extend_from_slice(prog);
                        t.extend_from_slice(b" --help' for more information.\n");
                        stderr_write(&t);
                        std::process::exit(1);
                    }
                }
            }
        } else {
            operands.push(a);
        }
        i += 1;
    }

    // Post-parse (digest.c main).
    if digest_length != 0 && algo != Algo::Blake2b {
        fail_msg(prog, b"--length is only supported with --algorithm=blake2b");
    }
    if digest_length > (BLAKE2B_MAX_LEN * 8) as u64 {
        let mut m = prog.to_vec();
        m.extend_from_slice(b": invalid length: ");
        m.extend_from_slice(&quote_locale(&digest_length_str));
        m.push(b'\n');
        stderr_write(&m);
        let mut m2 = prog.to_vec();
        m2.extend_from_slice(b": maximum digest length for ");
        m2.extend_from_slice(&quote_locale(ALGO_TAGS[Algo::Blake2b as usize]));
        m2.extend_from_slice(b" is 512 bits\n");
        stderr_write(&m2);
        std::process::exit(1);
    }
    if digest_length == 0 {
        digest_length = ALGO_BITS[algo as usize] as u64;
    }
    let digest_hex_bytes = (digest_length / 4) as usize;

    if o.do_check && algorithm_specified && matches!(algo, Algo::Bsd | Algo::Sysv | Algo::Crc) {
        fail_msg(
            prog,
            b"--check is not supported with --algorithm={bsd,sysv,crc}",
        );
    }
    if base64_digest && raw_digest {
        usage_fail_msg(prog, b"--base64 and --raw are mutually exclusive");
    }
    if o.prefix_tag && o.binary == 0 {
        usage_fail_msg(prog, b"--text mode is only supported with --untagged");
    }
    if o.digest_delim != b'\n' && o.do_check {
        usage_fail_msg(
            prog,
            b"the --zero option is not supported when verifying checksums",
        );
    }
    if o.binary >= 0 && o.do_check {
        usage_fail_msg(
            prog,
            b"the --binary and --text options are meaningless when verifying checksums",
        );
    }
    if o.ignore_missing && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --ignore-missing option is meaningful only when verifying checksums",
        );
    }
    if o.status_only && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --status option is meaningful only when verifying checksums",
        );
    }
    if o.warn && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --warn option is meaningful only when verifying checksums",
        );
    }
    if o.quiet && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --quiet option is meaningful only when verifying checksums",
        );
    }
    if o.strict && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --strict option is meaningful only when verifying checksums",
        );
    }
    if o.binary < 0 {
        o.binary = 0;
    }

    let d = Dig {
        prog: prog.to_vec(),
        status_only: o.status_only,
        warn: o.warn,
        ignore_missing: o.ignore_missing,
        quiet: o.quiet,
        strict: o.strict,
        bsd_reversed: std::cell::Cell::new(-1),
        have_read_stdin: std::cell::Cell::new(false),
        cksum_algorithm: std::cell::Cell::new(algo),
        algorithm_specified,
        digest_length: std::cell::Cell::new(digest_length as u32),
        digest_hex_bytes: std::cell::Cell::new(digest_hex_bytes),
        base64_digest,
        cksum_debug,
        debug_printed: std::cell::Cell::new(false),
    };
    let has_operands = !operands.is_empty();
    if operands.is_empty() {
        operands.push(b"-".to_vec());
    }
    if raw_digest && operands.len() > 1 {
        fail_msg(
            prog,
            b"the --raw option is not supported with multiple files",
        );
    }

    let mut ok = true;
    for file in &operands {
        if o.do_check {
            ok &= digest_check_cksum(&d, file);
        } else {
            match digest_file(&d, file) {
                Ok((digest, length, _missing)) => match d.algo() {
                    Algo::Bsd => output_bsd(
                        &d,
                        file,
                        &digest,
                        raw_digest,
                        o.digest_delim,
                        has_operands,
                        length,
                    ),
                    Algo::Sysv => output_sysv(
                        &d,
                        file,
                        &digest,
                        raw_digest,
                        o.digest_delim,
                        has_operands,
                        length,
                    ),
                    Algo::Crc => output_crc(
                        &d,
                        file,
                        &digest,
                        raw_digest,
                        o.digest_delim,
                        has_operands,
                        length,
                    ),
                    _ => output_file(
                        &d,
                        file,
                        o.binary,
                        &digest,
                        raw_digest,
                        o.prefix_tag,
                        o.digest_delim,
                        has_operands,
                        length,
                    ),
                },
                Err(_) => ok = false,
            }
        }
    }

    if d.have_read_stdin.get() {
        // SAFETY: fclose stdin once.
        if unsafe { libc::fclose(stdin) } == libc::EOF {
            let e = errno_val();
            let mut m = prog.to_vec();
            m.extend_from_slice(b": standard input: ");
            m.extend_from_slice(&errno_str(e));
            m.push(b'\n');
            stderr_write(&m);
            std::process::exit(1);
        }
    }

    std::process::exit(if ok { 0 } else { 1 });
}

struct OptState {
    do_check: bool,
    status_only: bool,
    warn: bool,
    ignore_missing: bool,
    quiet: bool,
    strict: bool,
    binary: i32,
    prefix_tag: bool,
    digest_delim: u8,
}

#[allow(clippy::too_many_arguments)]
fn apply_cksum_opt(
    code: i32,
    optarg: Option<&[u8]>,
    o: &mut OptState,
    algo: &mut Algo,
    algorithm_specified: &mut bool,
    digest_length_str: &mut Vec<u8>,
    digest_length: &mut u64,
    base64_digest: &mut bool,
    raw_digest: &mut bool,
    cksum_debug: &mut bool,
    prog: &[u8],
) {
    match code {
        c if c == ALGO_OPTION => {
            *algo = algo_from_arg(prog, optarg.unwrap());
            *algorithm_specified = true;
        }
        c if c == LEN_OPTION => {
            let arg = optarg.unwrap();
            *digest_length = parse_digest_length(prog, arg);
            *digest_length_str = arg.to_vec();
            if *digest_length % 8 != 0 {
                let mut m = prog.to_vec();
                m.extend_from_slice(b": invalid length: ");
                m.extend_from_slice(&quote_locale(arg));
                m.push(b'\n');
                stderr_write(&m);
                fail_msg(prog, b"length is not a multiple of 8");
            }
        }
        c if c == DEBUG_PROGRAM_OPTION => *cksum_debug = true,
        c if c == BASE64_OPTION => *base64_digest = true,
        c if c == RAW_OPTION => *raw_digest = true,
        c if c == UNTAG_OPTION => o.prefix_tag = false,
        c if c == b'c' as i32 => o.do_check = true,
        c if c == STATUS_OPTION => {
            o.status_only = true;
            o.warn = false;
            o.quiet = false;
        }
        c if c == b'b' as i32 => o.binary = 1,
        c if c == b't' as i32 => o.binary = 0,
        c if c == b'w' as i32 => {
            o.status_only = false;
            o.warn = true;
            o.quiet = false;
        }
        c if c == IGNORE_MISSING_OPTION => o.ignore_missing = true,
        c if c == QUIET_OPTION => {
            o.status_only = false;
            o.warn = false;
            o.quiet = true;
        }
        c if c == STRICT_OPTION => o.strict = true,
        c if c == TAG_OPTION => {
            o.prefix_tag = true;
            o.binary = 1;
        }
        c if c == b'z' as i32 => o.digest_delim = 0,
        -2 => usage_success(prog),
        -3 => {
            stdout_write(CKSUM_VERSION.as_bytes());
            std::process::exit(0);
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    #[test]
    fn sm3_abc() {
        let mut c = Sm3::new();
        c.update(b"abc");
        let d = c.finish();
        assert_eq!(
            d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn sha512_abc() {
        let mut c = Sha512::new(false);
        c.update(b"abc");
        let d = c.finish(64);
        assert_eq!(
            d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn sha384_abc() {
        let mut c = Sha512::new(true);
        c.update(b"abc");
        let d = c.finish(48);
        assert_eq!(
            d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }
}
