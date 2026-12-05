package inbound_test

import (
	"net"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"
)

// The two ways the mikan panel asks a Citrus app to split the TLS hello: the
// records in one write, or each record in a write of its own after a pause
// (a short one here, to keep the tests fast).
var fragmentModes = map[string]outbound.FragmentOption{
	"records": {Packets: "tlshello", Length: "100-200", Delay: "0"},
	"writes":  {Packets: "tlshello", Length: "100-200", Delay: "1-2"},
}

// The Citrus servers take a ClientHello cut by fragment-opts: VLESS over TLS
// and REALITY, with Vision and over gRPC, Trojan and AnyTLS.
func TestInboundFragment(t *testing.T) {
	tlsIn := func() inbound.VlessOption {
		return inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey}
	}
	realityIn := func() inbound.VlessOption {
		return inbound.VlessOption{RealityConfig: inbound.RealityConfig{
			Dest:        net.JoinHostPort(realityDest, "443"),
			PrivateKey:  realityPrivateKey,
			ShortID:     []string{realityShortid},
			ServerNames: []string{realityDest},
		}}
	}
	for name, fragment := range fragmentModes {
		t.Run(name, func(t *testing.T) {
			tlsOut := outbound.VlessOption{TLS: true, Fingerprint: tlsFingerprint, FragmentOpts: fragment}
			realityOut := outbound.VlessOption{
				TLS:               true,
				ServerName:        realityDest,
				RealityOpts:       outbound.RealityOptions{PublicKey: realityPublickey, ShortID: realityShortid},
				ClientFingerprint: "chrome",
				FragmentOpts:      fragment,
			}
			t.Run("VLESS TLS", func(t *testing.T) {
				testInboundVless(t, tlsIn(), tlsOut)
			})
			t.Run("VLESS TLS Vision", func(t *testing.T) {
				out := tlsOut
				out.Flow = "xtls-rprx-vision"
				testInboundVless(t, tlsIn(), out)
			})
			t.Run("VLESS REALITY", func(t *testing.T) {
				testInboundVless(t, realityIn(), realityOut)
			})
			t.Run("VLESS REALITY Vision", func(t *testing.T) {
				out := realityOut
				out.Flow = "xtls-rprx-vision"
				testInboundVless(t, realityIn(), out)
			})
			t.Run("VLESS REALITY gRPC", func(t *testing.T) {
				in := realityIn()
				in.GrpcServiceName = "GunService"
				out := realityOut
				out.Network, out.GrpcOpts = "grpc", outbound.GrpcOptions{GrpcServiceName: "GunService"}
				testInboundVless(t, in, out)
			})
			t.Run("Trojan TLS", func(t *testing.T) {
				testInboundTrojan(t,
					inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey},
					outbound.TrojanOption{Fingerprint: tlsFingerprint, FragmentOpts: fragment})
			})
			t.Run("AnyTLS", func(t *testing.T) {
				testInboundAnyTLS(t,
					inbound.AnyTLSOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey},
					outbound.AnyTLSOption{Fingerprint: tlsFingerprint, FragmentOpts: fragment})
			})
		})
	}
}
