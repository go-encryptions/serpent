package serpent

import (
	"bytes"
	"testing"

	"github.com/go-encryptions/blocktest"
)

// Botan's src/tests/data/block/serpent.vec: standard (non-reversed) order.
func TestBotanVectors(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-serpent.vec", 1000)
}

// Differential corpus produced by internal/genbotan from the installed
// `botan cipher` (Serpent/CBC/NoPadding with a zero IV on one block).
func TestBotanDifferential(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan-diff.vec", 600)
}

func TestKeySize(t *testing.T) {
	blocktest.KeySizes[KeySizeError](t, NewCipher, 40, 16, 24, 32)
}

func TestPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	blocktest.Panics(t, c)
}

func TestInPlace(t *testing.T) {
	c, _ := NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	blocktest.InPlace(t, c)
}

// EncryptBlocks and DecryptBlocks must equal block-by-block Encrypt and
// Decrypt for every length around the 4-block batch, for every key size, out
// of place and in place.
func TestBlocks(t *testing.T) {
	blocktest.Blocks(t, NewCipher, 11, 16, 24, 32)
}

// The batch path must also agree with Botan's vectors: every vector's blocks
// are run through EncryptBlocks as one call.
func TestBlocksVectors(t *testing.T) {
	for _, path := range []string{"testdata/botan-serpent.vec", "testdata/botan-diff.vec"} {
		for _, v := range blocktest.ReadVectors(t, path) {
			b, err := NewCipher(v.Key)
			if err != nil {
				t.Fatal(err)
			}
			c := blocktest.AsBlocks(t, b)
			got := make([]byte, len(v.In))
			c.EncryptBlocks(got, v.In)
			if !bytes.Equal(got, v.Out) {
				t.Fatalf("%s: EncryptBlocks differs from vector", path)
			}
			c.DecryptBlocks(got, v.Out)
			if !bytes.Equal(got, v.In) {
				t.Fatalf("%s: DecryptBlocks differs from vector", path)
			}
		}
	}
}

func TestBlocksPanics(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	blocktest.BlocksPanics(t, blocktest.AsBlocks(t, c))
}

func FuzzRoundTrip(f *testing.F) {
	f.Add(make([]byte, 16), make([]byte, 16))
	f.Add(make([]byte, 24), []byte("0123456789abcdef"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xa5}, 16))
	// 11 blocks: two 4-block batches and a 3-block tail, so a plain `go test`
	// reaches the batched lanes.
	long := make([]byte, 176)
	for i := range long {
		long[i] = byte(i*13 + 5)
	}
	f.Add(bytes.Repeat([]byte{0x3c}, 32), long)
	// 40 blocks: two 16-block chunks, one 8-block chunk and no tail, and
	// 37 blocks (16 + 16 + 4 + 1) cut from the same bytes, for the vector
	// kernels of amd64.
	huge := make([]byte, 1648) // 103 blocks: 48 + 48 + 7, and every shorter cut
	for i := range huge {
		huge[i] = byte(i*7 + 3)
	}
	f.Add(bytes.Repeat([]byte{0x5a}, 16), huge)
	f.Add(bytes.Repeat([]byte{0x5a}, 24), huge[:37*16+5])
	f.Add(bytes.Repeat([]byte{0x5a}, 32), huge[:62*16])
	f.Fuzz(func(t *testing.T, key, block []byte) {
		c, err := NewCipher(key)
		if len(key) != 16 && len(key) != 24 && len(key) != 32 {
			if err == nil {
				t.Fatal("bad key accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		// The batched path against block-by-block, on 0..103 fuzzed blocks.
		n := min(len(block)/16, 103)
		blocktest.CheckBlocks(t, blocktest.AsBlocks(t, c), block[:16*n])
		if len(block) < 16 {
			return
		}
		blocktest.RoundTrip(t, c, block)
	})
}

func benchBlock(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlock(b, c, 4096, dec)
}

// benchBlocks is the shape of `botan speed`: one 4 KiB buffer (an XTS sector),
// 256 blocks per call, ECB-style.
func benchBlocks(b *testing.B, dec bool) {
	c, _ := NewCipher(bytes.Repeat([]byte{7}, 32))
	blocktest.BenchBlocks(b, blocktest.AsBlocks(b, c), 4096, dec)
}

func BenchmarkEncrypt(b *testing.B)       { benchBlock(b, false) }
func BenchmarkDecrypt(b *testing.B)       { benchBlock(b, true) }
func BenchmarkEncryptBlocks(b *testing.B) { benchBlocks(b, false) }
func BenchmarkDecryptBlocks(b *testing.B) { benchBlocks(b, true) }
