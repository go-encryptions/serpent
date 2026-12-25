// Package botanbench makes Botan's `botan speed Serpent` readable as Go
// benchmarks, so abbench can interleave it with this module's own
// BenchmarkEncrypt / BenchmarkDecrypt and benchstat can compare them.
//
// Each benchmark reports ns/op for one 4096-byte buffer, the same unit as the
// serpent benchmarks. Run it with
//
//	go test -c ./internal/botanbench && ./botanbench.test -test.bench . -botan.clear-cpuid=neon
package botanbench

import (
	"testing"

	"github.com/go-encryptions/blocktest/botanbench"
)

var speed = botanbench.New("Serpent", 4096)

func BenchmarkEncrypt(b *testing.B) { speed.Encrypt(b) }
func BenchmarkDecrypt(b *testing.B) { speed.Decrypt(b) }

// Botan's own speed test is a batch call, so it is also the reference for
// serpent's EncryptBlocks and DecryptBlocks; abbench pairs benchmarks by name.
func BenchmarkEncryptBlocks(b *testing.B) { speed.Encrypt(b) }
func BenchmarkDecryptBlocks(b *testing.B) { speed.Decrypt(b) }
