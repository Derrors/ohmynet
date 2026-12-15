package secret_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
)

func TestSealAndOpenRecordDomainIsolationAndLegacyCompatibility(t *testing.T) {
	mk := &secret.MasterKey{Bytes: bytes.Repeat([]byte{0x42}, 32), Version: 1}

	// 以下三组样本由旧版 SealRecord(mk, "<domain>:<id>", plaintext) 生成，
	// 断言引入强类型 RecordDomain 后 AAD 字节完全一致，存量密文无需迁移即可解密。
	goldenCases := []struct {
		name     string
		domain   secret.RecordDomain
		recordID string
		ct       string
		nonce    string
		want     string
	}{
		{
			name:     "snapshot",
			domain:   secret.RecordDomainSnapshot,
			recordID: "rec-snap-001",
			ct:       "IHaVOetkia3ndCSmyv2HoQZfU2na+p3GQZhepQZns0x/6B0=",
			nonce:    "6bQcdSTAIwuwiCSN",
			want:     "snapshot-payload-v1",
		},
		{
			name:     "proxy_snapshot",
			domain:   secret.RecordDomainProxySnapshot,
			recordID: "rec-psnap-001",
			ct:       "HTtqZDJhYPVi6i1C4rmbqdhNGmm+jBtGEd4rvMHH52yp+aNxjUv4jX8=",
			nonce:    "bZvkcLtS6roTIY/k",
			want:     "proxy-snapshot-payload-v1",
		},
		{
			name:     "proxy_manual_node",
			domain:   secret.RecordDomainProxyManualNode,
			recordID: "rec-node-001",
			ct:       "KUBA4fS1tSaZOecHkwNt4HJllwYiyi+77EpDUwel9uA+",
			nonce:    "INgFScVK3BF5fVyT",
			want:     `{"name":"node-a"}`,
		},
	}

	allDomains := []secret.RecordDomain{
		secret.RecordDomainSnapshot,
		secret.RecordDomainProxySnapshot,
		secret.RecordDomainProxyManualNode,
	}

	for _, tc := range goldenCases {
		t.Run("legacy_"+tc.name, func(t *testing.T) {
			got, err := secret.OpenRecord(mk, tc.domain, tc.recordID, tc.ct, tc.nonce)
			if err != nil {
				t.Fatalf("OpenRecord(%s): %v", tc.name, err)
			}
			if got != tc.want {
				t.Fatalf("OpenRecord(%s) = %q, want %q", tc.name, got, tc.want)
			}
			for _, other := range allDomains {
				if other == tc.domain {
					continue
				}
				if _, err := secret.OpenRecord(mk, other, tc.recordID, tc.ct, tc.nonce); !errors.Is(err, secret.ErrDecryptFailed) {
					t.Fatalf("expected cross-domain OpenRecord(%s -> %+v) to fail with ErrDecryptFailed, got %v", tc.name, other, err)
				}
			}
			if _, err := secret.OpenRecord(mk, secret.RecordDomain{}, tc.recordID, tc.ct, tc.nonce); !errors.Is(err, secret.ErrDecryptFailed) {
				t.Fatalf("expected zero RecordDomain OpenRecord to fail with ErrDecryptFailed, got %v", err)
			}
		})
	}

	t.Run("roundtrip_and_zero_domain_rejected", func(t *testing.T) {
		if _, _, _, err := secret.SealRecord(mk, secret.RecordDomain{}, "rec-1", "payload"); err == nil {
			t.Fatal("expected SealRecord with zero RecordDomain to fail")
		}
		ct, nonce, ver, err := secret.SealRecord(mk, secret.RecordDomainSnapshot, "rec-roundtrip", "secret-body")
		if err != nil {
			t.Fatalf("SealRecord: %v", err)
		}
		if ver != 1 {
			t.Fatalf("expected key version 1, got %d", ver)
		}
		plain, err := secret.OpenRecord(mk, secret.RecordDomainSnapshot, "rec-roundtrip", ct, nonce)
		if err != nil || plain != "secret-body" {
			t.Fatalf("OpenRecord roundtrip: plain=%q err=%v", plain, err)
		}
		if _, err := secret.OpenRecord(mk, secret.RecordDomainProxyManualNode, "rec-roundtrip", ct, nonce); !errors.Is(err, secret.ErrDecryptFailed) {
			t.Fatalf("expected cross-domain OpenRecord to fail with ErrDecryptFailed, got %v", err)
		}
		if _, err := secret.OpenRecord(mk, secret.RecordDomainSnapshot, "rec-other", ct, nonce); !errors.Is(err, secret.ErrDecryptFailed) {
			t.Fatalf("expected wrong recordID OpenRecord to fail with ErrDecryptFailed, got %v", err)
		}
	})
}
