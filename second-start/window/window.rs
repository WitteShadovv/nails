// One page over the whole screen, with a mouse: a white card with a title, text, a field, buttons.
//   window KIND ANSWER:LABEL...   KIND is words, text or none. "n10" is none for ten seconds,
//                                 "show" does not wait, "end" gives the screen back to the text
// It opens nothing itself. Who starts it hands over 0 the keys of our text screen, 3 the page,
// 4 the picture memory, 5 the mouse and 6 a file that keeps the place of the pointer. The last two
// may be missing. What must not stand in a file comes as PAGE and WORDS in the environment.
// It says the answer and ends with 0. After any other end call "window end" and take the text. Call
// it after the last page too: until then Linux shows no other screen, so nobody could log in.
// The button without an answer goes with Enter and gives what was typed, in a field with a "="
// before it. Any other gives its answer. A dot before the answer puts it below the card.
use std::io::{Read, Result, Seek, SeekFrom, Write};
use std::{env, fs::File, os::fd::FromRawFd, process::exit, ptr::null, time::Instant};

unsafe extern "C" {
    safe fn getuid() -> u32;
    fn syscall(number: i64, ...) -> i64;
    fn setgroups(count: usize, groups: *const u32) -> i32;
    fn setgid(group: u32) -> i32;
    fn setuid(user: u32) -> i32;
    fn ioctl(file: i32, order: i32, ...) -> i32;
    fn prctl(order: i32, ...) -> i32;
    fn signal(number: i32, what: usize) -> usize;
    fn select(n: i32, r: &mut [u64; 16], w: *const u8, e: *const u8, t: &mut [i64; 2]) -> i32;
}

const GROUND: u32 = 0xb9c5d1; // the whole screen
const CARD: u32 = 0xf4f6f9;
const FIELD: u32 = 0xffffff;
const EDGE: u32 = 0x76879a; // around all that can be clicked
const QUIET: u32 = 0xdde4ec; // buttons on the card
const FOOT: u32 = 0xa8b6c5; // buttons below it
const TEXT: u32 = 0x1b2632;
const SOFT: u32 = 0x4a5867;
const GREY: u32 = 0x56667a;
const BLUE: u32 = 0x2a5885; // goes with Enter
const AMBER: u32 = 0x8f5200; // a notice, a wrong word

static WORDS: &str = include_str!(env!("WORDS"));
// LETTERS, made by default.nix: the number of a letter, then thin and bold its width and its
// outline in curves of three points. The first one is an empty box, for all that we do not have
include!(env!("LETTERS"));

type Font = (f32, usize); // the size, and 1 when it is bold
const BODY: Font = (26., 0);
const WORD: Font = (28., 1);

fn letter(c: char, bold: usize) -> &'static (f32, &'static [[i16; 6]]) {
    let place = LETTERS.binary_search_by_key(&(c as u32), |l| l.0);
    &LETTERS[place.unwrap_or(0)].1[bold]
}
fn width(words: &str, (size, bold): Font) -> f32 {
    words.chars().map(|c| letter(c, bold).0).sum::<f32>() * size / 2048.
}
// cut off where the room ends, because a stranger chooses the name of his Wi-Fi
fn fit(words: &str, font: Font, room: f32) -> String {
    if width(words, font) <= room {
        return words.into();
    }
    let mut left = room - width("…", font);
    let fits = |c: &char| {
        left -= width(c.encode_utf8(&mut [0; 4]), font);
        left >= 0.
    };
    words.chars().take_while(fits).chain(['…']).collect()
}

// Adds one straight piece of an outline. Each point gets how much of it lies to the right of the
// piece. Summed up from the left that is how much of a point lies inside of the letter
fn edge(cover: &mut [f32], wide: usize, a: [f32; 2], b: [f32; 2]) {
    let (a, b, sign) = if a[1] < b[1] { (a, b, 1.) } else { (b, a, -1.) };
    for row in a[1] as usize..b[1].ceil() as usize {
        let (from, to) = (a[1].max(row as f32), b[1].min(row as f32 + 1.));
        let x = |y| a[0] + (b[0] - a[0]) * (y - a[1]) / (b[1] - a[1]).max(1e-9);
        let parts = ((x(to) - x(from)).abs() * 4.).ceil().max(1.);
        for i in 0..parts as usize {
            let at: f32 = x(from + (to - from) * (i as f32 + 0.5) / parts);
            let (cell, part) = (row * wide + at as usize, sign * (to - from) / parts);
            cover[cell] += part * (1. - at.fract());
            cover[cell + 1] += part * at.fract();
        }
    }
}

// the words that begin so. When there are none "wrong" is true and it is those that are close
fn look(word: &str) -> (bool, Vec<&'static str>) {
    let all = |good: &dyn Fn(&str) -> bool| WORDS.lines().filter(|w| good(w)).collect();
    let begin: Vec<_> = all(&|w| !word.is_empty() && w.starts_with(word));
    if word.is_empty() || !begin.is_empty() {
        return (false, begin);
    }
    (true, all(&|w| one_slip(word.as_bytes(), w.as_bytes())))
}
// a letter too many, missing, wrong, or two swapped
fn one_slip(a: &[u8], b: &[u8]) -> bool {
    match (a, b) {
        ([p, a @ ..], [q, b @ ..]) if p == q => one_slip(a, b),
        ([p, q, a @ ..], [r, s, b @ ..]) if (p, q, a) == (s, r, b) => true,
        ([_, x @ ..], [_, y @ ..]) => x == b || x == y || a == y,
        _ => a.len() + b.len() == 1,
    }
}

#[derive(Clone)]
enum Answer {
    Look(usize),        // at one of the five words again
    Take(&'static str), // a word that we suggest
    Enter,
    Say(String),
}

#[derive(Default)]
struct Window {
    wide: usize, // the screen, in points
    high: usize,
    scale: f32,
    back: Vec<u32>,                 // all but the pointer
    spots: Vec<([f32; 4], Answer)>, // all that can be clicked
    ring: Option<usize>,            // the spot that the keys have reached
    words: [String; 6],             // the first is the field too, the last stays empty
    at: usize,                      // the word that is typed, 5 when all are done
    again: bool,                    // the next letter begins it anew
    same: bool,                     // these words come from the page before
    strange: bool,                  // the last key was no letter from a to z
}

// All sizes are meant for 1920x1080. The middle stays the middle on every screen.
impl Window {
    fn x(&self, x: f32) -> f32 {
        (self.wide / 2) as f32 + (x - 960.) * self.scale
    }
    fn y(&self, y: f32) -> f32 {
        (self.high / 2) as f32 + (y - 540.) * self.scale
    }
    fn dot(&mut self, x: usize, y: usize, color: u32, part: f32) {
        if part > 0.002 && x < self.wide && y < self.high {
            let old = &mut self.back[y * self.wide + x];
            let part = (part.min(1.) * 255. + 0.5) as u32;
            let mix = |s: u32| ((*old >> s & 255) * (255 - part) + (color >> s & 255) * part) / 255;
            *old = mix(16) << 16 | mix(8) << 8 | mix(0);
        }
    }
    // left, top, width, height and how round its corners are
    fn block(&mut self, [x, y, w, h, round]: [f32; 5], color: u32) {
        let [left, right] = [x, x + w].map(|x| (self.x(x) + 0.5).floor());
        let [top, end] = [y, y + h].map(|y| (self.y(y) + 0.5).floor());
        let round = (round * self.scale + 0.5).floor();
        let deep = |i: usize, from: f32, to: f32| {
            let at = i as f32 + 0.5;
            (from + round - at).max(at - to + round).max(0.)
        };
        for j in top as usize..self.high.min(end as usize) {
            let dy = deep(j, top, end);
            for i in left as usize..self.wide.min(right as usize) {
                let dx = deep(i, left, right);
                if dx == 0. || dy == 0. {
                    self.back[j * self.wide + i] = color;
                } else {
                    // a round corner, its edge is mixed with what lies below
                    self.dot(i, j, color, round + 0.5 - dx.hypot(dy));
                }
            }
        }
    }
    fn framed(&mut self, at: [f32; 5], color: u32, edge: u32, thick: f32) {
        let e = (thick * self.scale).round() / self.scale; // whole points, so it is even
        let [x, y, w, h, round] = at;
        self.block(at, edge);
        self.block([x + e, y + e, w - 2. * e, h - 2. * e, round - e], color);
    }
    // gives back where the next letter would stand
    fn text(&mut self, x: f32, y: f32, font: Font, color: u32, words: &str) -> f32 {
        let words = &fit(words, font, 1900. - x);
        let size = font.0 * self.scale;
        // no letter is higher than one and a half sizes, deeper than half of one, or leaves its
        // place by a whole one
        let (space, base) = (size.ceil() + 1., (1.5 * size).floor());
        let wide = (width(words, font) * self.scale + 2. * space) as usize + 1;
        let (left, top) = (self.x(x) - space, self.y(y).floor() - base);
        let mut cover = vec![0.; wide * 2 * space as usize];
        let mut at = left.fract() + space;
        for c in words.chars() {
            let (step, outline) = letter(c, font.1);
            for curve in *outline {
                let [ax, ay, bx, by, cx, cy] = curve.map(|v| v as f32 * size / 2048.);
                let point = |i: usize| {
                    let t = i as f32 / 8.;
                    let mix = |a, b, c| (1. - t) * ((1. - t) * a + 2. * t * b) + t * t * c;
                    [at + mix(ax, bx, cx), base - mix(ay, by, cy)]
                };
                (0..8).for_each(|i| edge(&mut cover, wide, point(i), point(i + 1)));
            }
            at += step * size / 2048.;
        }
        for (j, row) in cover.chunks(wide).enumerate() {
            let mut inside: f32 = 0.;
            for (i, part) in row.iter().enumerate() {
                inside += part;
                self.dot(left as usize + i, top as usize + j, color, inside.abs());
            }
        }
        x + width(words, font)
    }
    fn middle(&mut self, x: f32, y: f32, font: Font, color: u32, words: &str) {
        self.text(x - width(words, font) / 2., y, font, color, words);
    }
    // broken between words, gives back where the next line begins
    fn lines(&mut self, x: f32, mut y: f32, color: u32, words: &str) -> f32 {
        let mut at = x;
        for word in words.split(' ') {
            let word = fit(word, BODY, 1486. - x);
            if at > x && at + width(&word, BODY) > 1486. {
                (at, y) = (x, y + 36.);
            }
            at = self.text(at, y, BODY, color, &word) + 26. * 0.28;
        }
        y + 36.
    }
    fn spot(&mut self, [x, y, w, h]: [f32; 4], answer: Answer) {
        if self.ring == Some(self.spots.len()) {
            let below = if y > 830. { GROUND } else { CARD };
            self.block([x - 8., y - 8., w + 16., h + 16., 18.], BLUE);
            self.block([x - 4., y - 4., w + 8., h + 8., 15.], below);
        }
        self.spots.push(([x, y, w, h], answer));
    }
    // as wide as its word, gives back where the next one stands
    fn button(&mut self, x: f32, y: f32, color: u32, label: &str, answer: Answer) -> f32 {
        let blue = color == BLUE;
        let (ink, edge) = if blue { (FIELD, BLUE) } else { (TEXT, EDGE) };
        let font = (26., blue as usize);
        let label = fit(label, font, 290.); // three of them fit beside "Switch off"
        let w = (width(&label, font) + 52.).floor();
        self.spot([x, y, w, 60.], answer);
        self.framed([x, y, w, 60., 12.], color, edge, 2.);
        self.middle(x + (w / 2.).floor(), y + 39., font, ink, &label);
        x + w + 12.
    }

    // the first box without exactly one word of the list, 5 when all are done
    fn first_open(&self) -> usize {
        let done = |w: &&String| matches!(look(w), (false, one) if one.len() == 1);
        self.words.iter().take_while(done).count()
    }
    // nothing typed is ever thrown away, a box that is not clear is marked
    fn next_box(&mut self) {
        let word = &mut self.words[self.at];
        let (wrong, hits) = look(word);
        if hits.len() == 1 && (!wrong || self.again || word.len() > 4) {
            *word = hits[0].into();
        }
        self.at += !word.is_empty() as usize;
        self.again = self.at < 5 && !self.words[self.at].is_empty();
        if self.at > 4 {
            self.at = self.first_open();
            self.again = look(&self.words[self.at]).0;
        }
    }
    fn draw_words(&mut self, noticed: bool) {
        for i in 0..5 {
            let (word, on) = (self.words[i].clone(), i == self.at);
            let (wrong, hits) = look(&word);
            let bad = wrong || !on && !word.is_empty() && hits.len() != 1;
            let x = 410. + (i * 445 / 2) as f32;
            let edge = [[EDGE, BLUE][on as usize], AMBER][bad as usize];
            let thick = [2., 4.][on as usize];
            self.spot([x, 362., 210., 88.], Answer::Look(i));
            self.framed([x, 362., 210., 88., 12.], FIELD, edge, thick);
            if on {
                let (mut ink, mut pale) = (TEXT, SOFT);
                if self.again {
                    self.block([x + 12., 384., 186., 44., 6.], edge);
                    (ink, pale) = (FIELD, FIELD);
                }
                let at = self.text(x + 18., 416., WORD, ink, &word);
                if hits.len() == 1 && !wrong {
                    self.text(at, 416., (28., 0), pale, &hits[0][word.len()..]);
                }
                if !self.again {
                    self.block([at + 1., 386., 2., 40., 0.], edge);
                }
            } else if bad {
                self.middle(x + 105., 416., WORD, AMBER, "?");
            } else if word.is_empty() {
                self.middle(x + 105., 415., BODY, GREY, &(i + 1).to_string());
            } else {
                for j in 0..5 {
                    self.block([x + 64. + j as f32 * 18., 401., 10., 10., 5.], TEXT);
                }
            }
        }
        if self.at > 4 || noticed {
            return;
        }
        let (wrong, hits) = look(&self.words[self.at]);
        // one that fits stands in the box already
        let few = hits.len() < 6 && hits.len() > !wrong as usize;
        let mut x = 410.;
        if wrong {
            let why = match few {
                true => "Not in the list. Did you mean",
                false => "This word is not in the list.",
            };
            x = (self.text(x, 517., BODY, TEXT, why) + 16.).floor();
        }
        for hit in hits.iter().filter(|_| few) {
            let color = if hits.len() == 1 { BLUE } else { QUIET };
            x = self.button(x, 478., color, hit, Answer::Take(hit));
        }
        let help = match (wrong, hits.len()) {
            _ if self.strange => "Only the letters a to z count here. Is the keyboard below right?",
            (true, 1) => "The space bar takes it. Or type the word again.",
            (true, _) => "Click the right one or type the word again.",
            (_, 0) => "The space bar goes on to the next word. No mouse? Tab and Enter work too.",
            (_, 1) if !self.again => "The space bar takes the word.",
            (_, 1) => "Like on your paper? Then press the space bar. If not, type it again.",
            (_, 2..6) => "Click your word or type one more letter.",
            _ => "Many words begin like this. Type one more letter.",
        };
        let y = if wrong { 562. } else { 517. };
        self.text(410., if few { 586. } else { y }, (24., 0), SOFT, help);
    }
    fn draw(&mut self, kind: &str, page: &str, buttons: &[(&str, &str)]) {
        let (words, field) = (kind.starts_with('w'), kind.starts_with('t'));
        let noticed = page.contains("\n>> ") && self.words[self.at].is_empty();
        let ready = !words || self.first_open() == 5;
        let number = |b: &(&str, &str)| b.0.starts_with(|c: char| c.is_ascii_digit());
        self.spots.clear();
        self.back.fill(GROUND);
        self.framed([340., 170., 1240., 660., 24.], CARD, 0xa3b1c0, 2.);
        let title = page.lines().next().unwrap_or("");
        self.text(410., 268., (46., 1), TEXT, title);
        let mut y = 318.;
        for line in page.lines().skip(1) {
            if let Some(notice) = line.strip_prefix(">> ") {
                if words && !noticed {
                    continue;
                }
                // something to read, its first sentence is bold
                let half = notice.find(". ").map_or(notice.len(), |n| n + 1);
                let (first, rest) = notice.split_at(half);
                let top = if words || field || y == 506. { 478. } else { y };
                let more = self.lines(496., 1e5, TEXT, rest.trim_start()) - 1e5;
                self.framed([410., top, 1100., 80. + more, 12.], 0xf9ebcf, AMBER, 2.);
                self.block([434., top + 24., 40., 40., 20.], AMBER);
                self.middle(454., top + 53., WORD, FIELD, "!");
                self.text(496., top + 53., (26., 1), TEXT, first);
                self.lines(496., top + 89., TEXT, rest.trim_start());
                y = top + 132. + more;
            } else if let Some(part) = line.strip_prefix('%') {
                let part = part.trim().parse::<usize>().unwrap_or(0).min(100); // a bar
                self.framed([410., 380., 1100., 36., 18.], QUIET, EDGE, 2.);
                let done = (36 + 1064 * part / 100) as f32;
                self.block([410., 380., done, 36., 18.], BLUE);
                y = 470.;
            } else if let Some(five) = line.strip_prefix('=') {
                for (i, word) in five.split(' ').take(5).enumerate() {
                    let x = 410. + (i * 445 / 2) as f32;
                    self.framed([x, 362., 210., 88., 12.], FIELD, EDGE, 2.);
                    self.middle(x + 105., 416., WORD, TEXT, word);
                }
                y = 512.;
            } else if let Some(date) = line.strip_prefix("    ") {
                self.block([410., 318., 1100., 120., 12.], QUIET);
                self.text(442., 393., (42., 1), TEXT, date);
                y = 506.;
            } else if let Some(small) = line.strip_prefix('~') {
                self.middle(960., 985., (22., 0), TEXT, small);
            } else if line.is_empty() {
                y += 14.;
            } else {
                y = self.lines(410., y, if y == 318. { SOFT } else { TEXT }, line);
                if buttons.first().is_some_and(number) {
                    y = 668.; // below the list
                }
            }
        }
        if words {
            self.draw_words(noticed);
        }
        if field {
            let mut seen = self.words[0].clone(); // of a long password only the end
            while width(&seen, (30., 1)) > 1040. {
                seen.remove(0);
            }
            self.framed([410., 362., 1100., 88., 12.], FIELD, BLUE, 4.);
            let at = self.text(434., 416., (30., 1), TEXT, &seen);
            self.block([at + 1., 386., 2., 40., 0.], BLUE);
        }
        let on_card = |b: &&(&str, &str)| !b.0.starts_with('.') && !number(b);
        let n = buttons.iter().filter(on_card).count();
        let (mut foot, mut k, mut list) = (340., 0, 0);
        for button in buttons {
            let (name, label) = *button;
            let say = Answer::Say(name.trim_start_matches('.').into());
            if name == ".off" {
                self.button(1403., 858., FOOT, label, say);
            } else if name.starts_with('.') {
                foot = self.button(foot, 858., FOOT, label, say);
            } else if number(button) {
                let x = (410 + list % 2 * 558) as f32;
                let y = (352 + list / 2 * 70) as f32;
                list += 1;
                self.spot([x, y, 542., 60.], say);
                self.framed([x, y, 542., 60., 12.], FIELD, EDGE, 2.);
                self.text(x + 24., y + 39., BODY, TEXT, &fit(label, BODY, 494.));
            } else {
                let w = (1100 - 16 * (n - 1)) / n;
                let (x, half) = ((410 + k * (w + 16)) as f32, (w / 2) as f32);
                let (w, main) = (w as f32, name.is_empty());
                let (color, edge, ink) = match (main, ready) {
                    (true, true) => (BLUE, BLUE, FIELD),
                    (true, false) => (QUIET, QUIET, GREY),
                    _ => (QUIET, EDGE, TEXT),
                };
                k += 1;
                self.spot([x, 698., w, 76.], if main { Answer::Enter } else { say });
                self.framed([x, 698., w, 76., 12.], color, edge, 2.);
                self.middle(x + half, 746., (28., main as usize), ink, label);
                if color == BLUE {
                    self.text(x + w - 90., 745., (22., 0), 0xcfe0f0, "Enter");
                }
            }
        }
    }

    // gives back the spot that it presses
    fn key(&mut self, k: &[u8], kind: &str, enter: Option<usize>) -> Option<usize> {
        let words = kind.starts_with('w');
        let (small, third) = (k[0] | 32, *k.get(2).unwrap_or(&0));
        let is_letter = small.is_ascii_lowercase();
        if words && self.same && self.at > 4 && is_letter {
            (self.at, self.again) = (0, true);
        }
        let (old, n) = (self.ring.take(), self.spots.len());
        let arrow = old.is_some() && b"ABCD".contains(&third);
        let word = &mut self.words[self.at];
        let mut press = None;
        if n > 0 && (k[0] == b'\t' || third == b'Z' || arrow) {
            let back = b"ADZ".contains(&third) as usize; // up, left, Shift and Tab
            self.ring = Some(old.map_or(n - back, |i| i + [1, n - 1][back]) % n);
        } else if k[0] == 27 {
            self.ring = old;
        } else if k[0] == b'\n' || k[0] == b' ' && old.is_some() {
            press = old.or(enter);
        } else if k[0] == 127 || k[0] == 8 {
            if word.pop().is_none() {
                self.at = self.at.saturating_sub(1); // back to the word before
            }
            self.again = false;
        } else if words && self.at < 5 && (k[0] == b' ' || k[0] == b'-') {
            self.next_box();
        } else if words && self.at < 5 && word.len() < 12 && is_letter {
            if self.again {
                word.clear();
            }
            word.push(small as char);
            (self.same, self.again) = (false, false);
        } else if kind.starts_with('t') && word.len() < 100 && k[0] > 31 {
            word.push_str(&String::from_utf8_lossy(k));
        }
        let no_letter = k[0] > 127 || k[0] > 32 && k[0] < b'A' && k[0] != b'-';
        self.strange = words && self.at < 5 && no_letter;
        if k[0] == b'\n' && words && old.is_none() && self.at < 5 {
            self.next_box();
            press = enter.filter(|_| self.first_open() == 5);
        }
        press
    }
}

struct Screen {
    memory: File,
    v: [u32; 40], // struct fb_var_screeninfo of Linux
    pitch: usize, // the bytes of a line, there can be more than the screen shows
}
impl Screen {
    fn new() -> Option<Screen> {
        let (mut v, mut f) = ([0; 40], [0u32; 20]);
        let told = unsafe { ioctl(4, 0x4600, &mut v) == 0 && ioctl(4, 0x4602, &mut f) == 0 };
        // 32 bits for a point, red, green and blue at 16, 8 and 0. f[9] is 2 when a point has its
        // color in itself and not a number out of a list of colors
        let good = [v[6], v[8], v[9], v[11], v[14], f[9]] == [32, 16, 8, 8, 0, 2];
        // with two graphics cards the first one can be another than the one that shows our console
        let mut ours = [9u32, 1];
        let shown = unsafe { ioctl(4, 0x460f, &mut ours) == 0 && ours[1] == 0 };
        (told && good && shown && v[0] * v[1] > 0 && f[12] >= v[0] * 4).then(|| Screen {
            memory: unsafe { File::from_raw_fd(4) },
            v,
            pitch: f[12] as usize,
        })
    }
    // Always all of it. That takes less time than to look for what is new, and Linux forgets to show
    // a line that is written alone (drm_fb_helper_memory_range_to_clip)
    fn show(&mut self, w: &Window, mx: usize, my: usize) -> Result<()> {
        let mut out = vec![0; w.high * self.pitch];
        for (line, points) in out.chunks_mut(self.pitch).zip(w.back.chunks(w.wide)) {
            for (to, color) in line.chunks_exact_mut(4).zip(points) {
                to.copy_from_slice(&color.to_le_bytes());
            }
        }
        let tall = (34. * w.scale) as usize; // the pointer
        for (down, y) in (my..w.high).take(tall).enumerate() {
            let side = down * 2 / 3;
            for (i, x) in (mx..w.wide).take(side + 1).enumerate() {
                let inside = i > 0 && i + 1 < side && down + 3 <= tall;
                out[y * self.pitch + x * 4..][..3].fill(inside as u8 * 255);
            }
        }
        let at = self.v[5] as usize * self.pitch + self.v[4] as usize * 4;
        let last = out.len() - self.pitch + w.wide * 4;
        self.memory.seek(SeekFrom::Start(at as u64))?;
        self.memory.write_all(&out[..last])
    }
}

// Pictures in place of text, and each key comes at once and is not shown. Or both back again
fn text_screen(back: bool) -> bool {
    let mut t = [0u32; 9]; // struct termios of Linux
    let mode = unsafe { ioctl(0, 0x4b3a, !back as u64) == 0 }; // KDSETMODE
    let keys = unsafe { ioctl(0, 0x5401, &mut t) == 0 };
    t[3] = t[3] & !10 | back as u32 * 10; // ICANON and ECHO
    t[0] &= !0x400; // IXON, else Ctrl S stops our text later
    t[5] = t[5] & 0xffff | 1 << 24; // a read waits for one key, however long
    mode && keys && unsafe { ioctl(0, 0x5404, &t) == 0 } // and forgets what was typed before
}

// one step of the filter: what to do, how far to jump when it is equal and when not, the value
#[repr(C)]
struct Step(u16, u8, u8, u32);

// From here on it can read, write, wait, take memory and end. All else is refused, for ever and
// also for somebody who gets in through a fault of ours: files, the net, programs, rights, orders
fn close_doors() -> bool {
    let (load, equal, answer) = (0x20, 0x15, 0x06);
    let (yes, not_permitted, nobody) = (0x7fff0000, 0x00050001, 65534);
    let mut f = vec![Step(load, 0, 0, 4), Step(equal, 1, 0, 0xc000003e)];
    f.extend([Step(answer, 0, 0, not_permitted), Step(load, 0, 0, 0)]);
    // read, write, lseek, mmap, munmap, brk, select, mremap, clock_gettime, exit_group
    for number in [0, 1, 8, 9, 11, 12, 23, 25, 228, 231] {
        f.extend([Step(equal, 0, 1, number), Step(answer, 0, 0, yes)]);
    }
    f.push(Step(answer, 0, 0, not_permitted));
    let person = getuid() != 0; // in the last save
    unsafe {
        // Rust catches these two to say more. A fault has to end us at once instead
        signal(7, 0);
        signal(11, 0);
        (person || setgroups(0, null()) == 0 && setgid(nobody) == 0 && setuid(nobody) == 0)
            && syscall(436, 7u64, !0u32 as u64, 0u64) == 0 // closes 7 and up, forgotten handles
            && prctl(4, 0u64) == 0 // no other program looks into it, and a crash leaves no copy
            && prctl(38, 1u64, 0u64, 0u64, 0u64) == 0 // nothing gives it rights
            && prctl(22, 2u64, &[f.len() as u64, f.as_ptr() as u64]) == 0
    }
}

// Which of these handles have something to read, a bit for each. When one is missing Linux says
// no. Then all of them, because reading tells which one it is
fn waiting(handles: u64, seconds: i64) -> u64 {
    let mut set = [0; 16];
    set[0] = handles;
    match unsafe { select(6, &mut set, null(), null(), &mut [seconds, 0]) } {
        0 => 0,
        1.. => set[0],
        _ => handles,
    }
}

fn main() {
    let text = |a: std::ffi::OsString| a.to_string_lossy().into_owned();
    let args: Vec<String> = env::args_os().skip(1).map(text).collect();
    let kind = args.first().map_or("end", |k| k);
    if kind == "end" {
        exit(!text_screen(true) as i32);
    }
    let mut screen = Screen::new().unwrap_or_else(|| exit(3));
    if !text_screen(false) || !close_doors() {
        exit(3);
    }
    let handle = |n| unsafe { File::from_raw_fd(n) };
    let (mut keys, mut news, mut mouse, mut place) = (handle(0), handle(3), handle(5), handle(6));
    let split = |b| str::split_once(b, ':').unwrap_or((b, ""));
    let buttons: Vec<_> = args[1..].iter().map(|b| split(b)).collect();
    let (wide, high) = (screen.v[0] as usize, screen.v[1] as usize);
    let mut w = Window::default();
    (w.wide, w.high, w.back) = (wide, high, vec![0; wide * high]);
    w.scale = (wide as f32 / 1300.).min(high as f32 / 1080.);
    let typed = env::var_os("WORDS").map(text).unwrap_or_default();
    if kind == "words" && typed.split('-').count() == 5 {
        w.words = [0, 1, 2, 3, 4, 5].map(|i| typed.split('-').nth(i).unwrap_or("").into());
        (w.same, w.at) = (true, 5);
    }
    let still = |x: i32, y: i32| (x.clamp(0, wide as i32 - 1), y.clamp(0, high as i32 - 1));
    let (mut mx, mut my) = still(w.x(1500.) as i32, w.y(1010.) as i32);
    let mut saved = [0; 8];
    _ = place.rewind(); // the window before this one left it at its end
    if place.read_exact(&mut saved).is_ok() {
        let at = u64::from_le_bytes(saved);
        (mx, my) = still(at as i32, (at >> 32) as i32);
    }
    let mut page = env::var_os("PAGE").map(text).unwrap_or_default();
    let (fixed, mut watch, mut down) = (!page.is_empty(), 1 | 1 << 5, false);
    let (left, mut start): (u64, _) = (
        kind.trim_start_matches('n').parse().unwrap_or(0),
        Instant::now(),
    );
    let answer = loop {
        let mut new = [0; 8192];
        // an empty page is the moment before the next one is written
        if !fixed
            && news.rewind().is_ok()
            && let Ok(n @ 1..) = news.read(&mut new)
        {
            page = String::from_utf8_lossy(&new[..n]).into();
        }
        w.draw(kind, &page, &buttons);
        let at = if kind == "show" { wide } else { mx as usize }; // it can't be moved now
        if page.is_empty() || screen.show(&w, at, my as usize).is_err() {
            exit(3); // without a page nobody would see that it waits
        }
        if kind == "show" {
            break String::new();
        }
        waiting(watch, 1);
        if left > 0 && start.elapsed().as_secs() >= left {
            break String::new();
        }
        let mut press = None;
        while press.is_none() && waiting(watch & !1, 0) != 0 {
            let mut m = [0; 3];
            if mouse.read(&mut m).unwrap_or(0) != 3 {
                watch = 1; // there is no mouse any more
                break;
            }
            let step = |v: u8| v as i8 as i32 * 3 / 2;
            (mx, my) = still(mx + step(m[1]), my - step(m[2]));
            // It counts when the button is let go, and only on a page that stood there for a moment.
            // Else the next page takes a double click or a hand that is not still as its own answer
            if m[0] & 1 == 0 && down && start.elapsed().as_millis() > 500 {
                press = w.spots.iter().rposition(|([x, y, wide, high], _)| {
                    (w.x(*x)..w.x(x + wide)).contains(&(mx as f32))
                        && (w.y(*y)..w.y(y + high)).contains(&(my as f32))
                });
            }
            down = m[0] & 1 == 1;
        }
        if waiting(1, 0) != 0 {
            // one by one, nothing typed fast is lost. Some keys send more than one byte
            let (mut k, mut one) = (vec![], [0]);
            while k.is_empty() || k.len() < 7 && waiting(1, 0) != 0 {
                if keys.read(&mut one).unwrap_or(0) == 0 {
                    exit(3); // our text screen is gone
                }
                k.extend(one);
                let order = k.len() > 2 && one[0] > 63 && one[0] != b'[';
                if order || k[0] != 27 && (k.len() > 3 || str::from_utf8(&k).is_ok()) {
                    break;
                }
            }
            let is_enter = |s: &([f32; 4], Answer)| matches!(s.1, Answer::Enter);
            press = w.key(&k, kind, w.spots.iter().rposition(is_enter));
        }
        match press.and_then(|p| w.spots.get(p).cloned()) {
            Some((_, Answer::Look(i))) => (w.at, w.again) = (i, true),
            Some((_, Answer::Take(word))) => {
                w.words[w.at] = word.into();
                w.same = false;
                w.next_box();
                start = Instant::now(); // the next box offers its words at the same place
            }
            Some((_, Answer::Say(name))) => break name,
            Some(_) if kind.starts_with('t') => break format!("={}", w.words[0]),
            Some(_) if !kind.starts_with('w') => break String::new(),
            Some(_) if w.first_open() == 5 => {
                let word = |w: &String| look(w).1[0];
                break w.words[..5].iter().map(word).collect::<Vec<_>>().join("-");
            }
            _ => (),
        }
    };
    let at = (mx as u64 | (my as u64) << 32).to_le_bytes();
    _ = place.rewind().and_then(|_| place.write_all(&at));
    exit(handle(1).write_all(answer.as_bytes()).is_err() as i32)
}
