package sessionkey

import "encoding/hex"

// The challenge fingerprint behind the session key (s7commplus
// v1_session_key/real_plc/fingerprint.py): HarpoS7 computes it with a white-boxed gate
// network that is, underneath, a fixed-key substitution-permutation network on AES's
// inverse S-box. Every constant was recovered from HarpoS7's gate network.

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var (
	invSbox = mustHex("52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb" +
		"547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd125" +
		"72f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d84" +
		"90d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b" +
		"3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e" +
		"47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af4" +
		"1fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cef" +
		"a0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d")
	fingerprintInputKey  = mustHex("84bf37e056af421191579ebc641c9fb3")
	fingerprintRoundKeys = [13]string{
		"3be4b25d87bcc3db", "ad4c460f7324d5cf", "643ee25f3892b80e", "d352fe09ba330dea", "2525c6a827cee55b",
		"71f7c262b60c0900", "54f7229eba99cbc6", "40a2f2cad7bfe29d", "bda945cd3d9beef6", "d2a3717b0ee1b5a4",
		"daa465fa78e749e0", "7600329783ca7cfe", "fe5240529c64dfd6",
	}
)

type wire struct {
	crumb   int
	sources [4]int
}

// fingerprintWiring: per round, for each new state byte, the crumb and its four source
// bytes, low crumb first.
var fingerprintWiring = [13][8]wire{
	{{1, [4]int{7, 6, 5, 4}}, {0, [4]int{3, 2, 1, 0}}, {0, [4]int{7, 6, 5, 4}}, {1, [4]int{3, 2, 1, 0}}, {2, [4]int{7, 6, 5, 4}}, {2, [4]int{3, 2, 1, 0}}, {3, [4]int{7, 6, 5, 4}}, {3, [4]int{3, 2, 1, 0}}},
	{{2, [4]int{2, 1, 0, 3}}, {3, [4]int{2, 1, 0, 3}}, {1, [4]int{2, 1, 0, 3}}, {0, [4]int{2, 1, 0, 3}}, {2, [4]int{4, 5, 6, 7}}, {3, [4]int{4, 5, 6, 7}}, {1, [4]int{4, 5, 6, 7}}, {0, [4]int{4, 5, 6, 7}}},
	{{3, [4]int{0, 4, 1, 5}}, {2, [4]int{0, 4, 1, 5}}, {0, [4]int{0, 4, 1, 5}}, {1, [4]int{0, 4, 1, 5}}, {3, [4]int{3, 7, 2, 6}}, {2, [4]int{3, 7, 2, 6}}, {0, [4]int{3, 7, 2, 6}}, {1, [4]int{3, 7, 2, 6}}},
	{{2, [4]int{5, 1, 4, 0}}, {1, [4]int{5, 1, 4, 0}}, {0, [4]int{5, 1, 4, 0}}, {3, [4]int{5, 1, 4, 0}}, {2, [4]int{6, 2, 7, 3}}, {3, [4]int{6, 2, 7, 3}}, {1, [4]int{6, 2, 7, 3}}, {0, [4]int{6, 2, 7, 3}}},
	{{3, [4]int{4, 0, 5, 3}}, {2, [4]int{4, 0, 5, 3}}, {1, [4]int{4, 0, 5, 3}}, {0, [4]int{4, 0, 5, 3}}, {0, [4]int{7, 2, 6, 1}}, {1, [4]int{7, 2, 6, 1}}, {3, [4]int{7, 2, 6, 1}}, {2, [4]int{7, 2, 6, 1}}},
	{{1, [4]int{4, 3, 5, 2}}, {3, [4]int{4, 3, 5, 2}}, {0, [4]int{4, 3, 5, 2}}, {2, [4]int{4, 3, 5, 2}}, {2, [4]int{7, 1, 6, 0}}, {0, [4]int{7, 1, 6, 0}}, {1, [4]int{7, 1, 6, 0}}, {3, [4]int{7, 1, 6, 0}}},
	{{0, [4]int{3, 4, 1, 7}}, {2, [4]int{2, 5, 0, 6}}, {3, [4]int{2, 5, 0, 6}}, {2, [4]int{3, 4, 1, 7}}, {1, [4]int{3, 4, 1, 7}}, {3, [4]int{3, 4, 1, 7}}, {1, [4]int{2, 5, 0, 6}}, {0, [4]int{2, 5, 0, 6}}},
	{{3, [4]int{1, 3, 2, 5}}, {2, [4]int{1, 3, 2, 5}}, {0, [4]int{1, 3, 2, 5}}, {2, [4]int{7, 0, 6, 4}}, {1, [4]int{1, 3, 2, 5}}, {0, [4]int{7, 0, 6, 4}}, {1, [4]int{7, 0, 6, 4}}, {3, [4]int{7, 0, 6, 4}}},
	{{0, [4]int{5, 2, 6, 4}}, {1, [4]int{3, 1, 7, 0}}, {1, [4]int{5, 2, 6, 4}}, {3, [4]int{3, 1, 7, 0}}, {2, [4]int{5, 2, 6, 4}}, {2, [4]int{3, 1, 7, 0}}, {3, [4]int{5, 2, 6, 4}}, {0, [4]int{3, 1, 7, 0}}},
	{{2, [4]int{0, 7, 2, 1}}, {0, [4]int{4, 5, 6, 3}}, {3, [4]int{0, 7, 2, 1}}, {1, [4]int{4, 5, 6, 3}}, {3, [4]int{4, 5, 6, 3}}, {1, [4]int{0, 7, 2, 1}}, {2, [4]int{4, 5, 6, 3}}, {0, [4]int{0, 7, 2, 1}}},
	{{2, [4]int{0, 6, 2, 4}}, {3, [4]int{0, 6, 2, 4}}, {0, [4]int{0, 6, 2, 4}}, {3, [4]int{7, 1, 5, 3}}, {2, [4]int{7, 1, 5, 3}}, {1, [4]int{7, 1, 5, 3}}, {1, [4]int{0, 6, 2, 4}}, {0, [4]int{7, 1, 5, 3}}},
	{{3, [4]int{4, 0, 3, 1}}, {0, [4]int{4, 0, 3, 1}}, {2, [4]int{4, 0, 3, 1}}, {1, [4]int{7, 2, 5, 6}}, {2, [4]int{7, 2, 5, 6}}, {0, [4]int{7, 2, 5, 6}}, {3, [4]int{7, 2, 5, 6}}, {1, [4]int{4, 0, 3, 1}}},
	{{3, [4]int{4, 2, 6, 0}}, {1, [4]int{4, 2, 6, 0}}, {2, [4]int{5, 1, 3, 7}}, {2, [4]int{4, 2, 6, 0}}, {0, [4]int{4, 2, 6, 0}}, {1, [4]int{5, 1, 3, 7}}, {3, [4]int{5, 1, 3, 7}}, {0, [4]int{5, 1, 3, 7}}},
}

// fingerprintOutputCrumbs: for each fingerprint nibble, most significant first, the
// crumb and the bytes a and b.
var fingerprintOutputCrumbs = [16][3]int{
	{3, 0, 6}, {3, 3, 2}, {3, 1, 5}, {3, 4, 7}, {2, 0, 6}, {2, 3, 2}, {2, 1, 5}, {2, 4, 7},
	{1, 0, 6}, {1, 3, 2}, {1, 1, 5}, {1, 4, 7}, {0, 0, 6}, {0, 3, 2}, {0, 1, 5}, {0, 4, 7},
}

// fingerprintOutputEncoding: for each fingerprint nibble, its value per crumb pair.
var fingerprintOutputEncoding = [16]string{
	"39fc6a4710bed285", "d3e086192cb475fa", "4813eb0752dfa9c6", "8f5ac7219d406e3b",
	"16d9f3e4ab25c870", "687c139af052dbe4", "5cb2ad73680e49f1", "d9a42f187b65e03c",
	"1c3e92d587bfa406", "218bd470a3cfe659", "14af6dbe970c5832", "2085fde91ca376b4",
	"f2d5a8961be3c704", "814e0635d9cf7ab2", "3ec4715b2680fad9", "e87d946c2a5b03f1",
}

// crumb is bits j and j+4 of v as a 2-bit value.
func crumb(v byte, j int) byte { return (v>>j)&1 | ((v>>(j+4))&1)<<1 }

func hexNibble(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

// Fingerprint is the 8-byte HarpoFingerprint of a challenge (its bytes 2..17 are used).
func Fingerprint(challenge []byte) [8]byte {
	var y [16]byte
	for i := range y {
		y[i] = invSbox[challenge[2+i]^fingerprintInputKey[i]]
	}
	var state [8]byte
	for i := range state {
		state[i] = y[i] ^ y[i+8]
	}
	for round := range fingerprintWiring {
		keys := mustHex(fingerprintRoundKeys[round])
		var next [8]byte
		for s, w := range fingerprintWiring[round] {
			var v byte
			for k, src := range w.sources {
				v |= crumb(state[src], w.crumb) << (2 * k)
			}
			next[s] = invSbox[v^keys[s]]
		}
		state = next
	}
	var out [8]byte
	nibble := func(n int) byte {
		c := fingerprintOutputCrumbs[n]
		index := crumb(state[c[1]], c[0]) | crumb(state[c[2]], c[0])<<2
		return hexNibble(fingerprintOutputEncoding[n][index])
	}
	for i := range out {
		out[i] = nibble(2*i)<<4 | nibble(2*i+1)
	}
	return out
}
