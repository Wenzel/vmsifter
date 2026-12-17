// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! The generator of Python's `random` module (CPython, `_randommodule.c` and `random.py`):
//! the same seed gives the same draws.

const N: usize = 624;
const M: usize = 397;

pub struct Mt19937 {
    state: [u32; N],
    index: usize,
}

impl Mt19937 {
    /// `random.seed(seed)`
    pub fn new(seed: u128) -> Self {
        // init_genrand(19650218)
        let mut mt = [0u32; N];
        mt[0] = 19650218;
        for i in 1..N {
            mt[i] = 1812433253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        // init_by_array(): the key is the seed in 32-bit words, the least significant first, no leading zero word
        let key: [u32; 4] = std::array::from_fn(|i| (seed >> (32 * i)) as u32);
        let key = &key[..(128 - seed.leading_zeros()).div_ceil(32).max(1) as usize];
        let (mut i, mut j) = (1, 0);
        for _ in 0..N.max(key.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1664525))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..N - 1 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { state: mt, index: N }
    }

    fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            let mt = &mut self.state;
            for k in 0..N {
                let y = (mt[k] & 0x8000_0000) | (mt[(k + 1) % N] & 0x7fff_ffff);
                mt[k] = mt[(k + M) % N] ^ (y >> 1) ^ if y & 1 == 0 { 0 } else { 0x9908_b0df };
            }
            self.index = 0;
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    /// `random.getrandbits(k)`, for k up to 128.
    pub fn getrandbits(&mut self, k: u32) -> u128 {
        // 32-bit words, the least significant first; the last one gives its high bits
        (0..k).step_by(32).fold(0, |bits, shift| {
            let word = self.next_u32() >> 32u32.saturating_sub(k - shift);
            bits | (word as u128) << shift
        })
    }

    /// `random.randrange(n)`: in `[0, n)`, n > 0.
    pub fn randrange(&mut self, n: u128) -> u128 {
        // not the bit length of n - 1: for 1, and for the powers of 2, one more bit is drawn
        let k = 128 - n.leading_zeros();
        loop {
            let r = self.getrandbits(k);
            if r < n {
                return r;
            }
        }
    }

    /// `random.randint(a, b)`: in `[a, b]`.
    pub fn randint(&mut self, a: u64, b: u64) -> u64 {
        a + self.randrange((b - a) as u128 + 1) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every value comes from CPython 3.14: `random.seed(seed)`, then the same calls.
    #[test]
    fn same_draws_as_python() {
        let python: [(u128, [u128; 16]); 5] = [
            (
                0,
                [
                    3626764237,
                    0,
                    97,
                    3823568514,
                    4776171008201404212,
                    9431353882395063546,
                    0,
                    1,
                    61,
                    5380749594200711087,
                    16751726038647824248,
                    0,
                    37,
                    572,
                    1749318759610081913,
                    14746374668458749500,
                ],
            ),
            (
                1,
                [
                    577090037,
                    1,
                    108,
                    7740669488,
                    4705193143269049553,
                    27585908342315281289,
                    0,
                    1,
                    83,
                    7274688936124774038,
                    1731403761479293229,
                    0,
                    50,
                    1772,
                    38849760603697497,
                    8215943604655495768,
                ],
            ),
            (
                0xDEAD_BEEF_CAFE_F00D,
                [
                    3769845604,
                    1,
                    106,
                    8561012463,
                    6233504416343181301,
                    7046646792325002158,
                    0,
                    0,
                    67,
                    3135660960704220121,
                    9037586660026410108,
                    0,
                    87,
                    1648,
                    1366227081167918362,
                    12437643901756479467,
                ],
            ),
            (
                (1 << 64) + 12345,
                [
                    2632172,
                    1,
                    116,
                    6119034322,
                    5611404205317389620,
                    30681316049863847791,
                    0,
                    1,
                    65,
                    5832138668087838649,
                    8806183667000277769,
                    0,
                    23,
                    1910,
                    1635037116780732954,
                    12137122835748409165,
                ],
            ),
            (
                (1 << 127) + 3,
                [
                    1905463819,
                    0,
                    63,
                    6347551262,
                    9439618993743054181,
                    7581323665080415820,
                    0,
                    0,
                    83,
                    9151982094690735567,
                    15289437939657622738,
                    0,
                    5,
                    1261,
                    5498858524975093522,
                    1639648714216347029,
                ],
            ),
        ];
        for (seed, expected) in python {
            let mut rng = Mt19937::new(seed);
            let draws = [
                rng.getrandbits(32),
                rng.getrandbits(1),
                rng.getrandbits(7),
                rng.getrandbits(33),
                rng.getrandbits(64),
                rng.getrandbits(65),
                rng.randrange(1),
                rng.randrange(2),
                rng.randrange(100),
                rng.randrange(i64::MAX as u128),
                rng.randrange(1 << 64),
                rng.randint(0, 0) as u128,
                rng.randint(1, 100) as u128,
                rng.randint(0, 2047) as u128,
                rng.randint(0, i64::MAX as u64) as u128,
                rng.randint(0, u64::MAX) as u128,
            ];
            assert_eq!(draws, expected, "seed {seed}");
        }
    }

    #[test]
    fn same_draws_as_python_after_the_state_is_renewed() {
        let mut rng = Mt19937::new(42);
        for _ in 0..2000 {
            rng.getrandbits(32);
        }
        let draws = [(); 3].map(|()| rng.randint(0, u64::MAX));
        assert_eq!(draws, [11894955086303191885, 7344380113481381365, 17860264434830101291]);
    }
}
