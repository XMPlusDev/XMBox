package node

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"

	"github.com/xmplusdev/xmbox/api"
)

func TestBuildCustomRouting(t *testing.T) {
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	custom := api.CustomRouting{
		Outbounds: []json.RawMessage{
			raw(`{"tag":"warp","type":"socks","server":"127.0.0.1","server_port":40000}`),
			raw(`{"tag":"chain","type":"socks","server":"127.0.0.1","server_port":1,"detour":"warp"}`),
			raw(`{"tag":"broken","type":"nonsense"}`),
			raw(`{"tag":"block","type":"direct"}`),
		},
		Rules: []json.RawMessage{
			raw(`{"action":"route","domain_suffix":["example.com"],"outbound":"warp","inbound":["someone_else"]}`),
			raw(`{"action":"route","port":[53],"outbound":"direct"}`),
			raw(`{"action":"route","domain_suffix":["x.com"],"outbound":"broken"}`),
		},
	}
	outbounds, rules, problems := buildCustomRouting(ctx, "node1", custom)
	if len(outbounds) != 3 || outbounds[0].options.Tag != "node1_out_warp" || !strings.Contains(outbounds[1].source, `"detour":"node1_out_warp"`) || outbounds[2].options.Tag != "node1_out_direct" {
		t.Fatal(outbounds, problems)
	}
	if len(rules) != 2 || len(problems) != 3 {
		t.Fatal(len(rules), problems)
	}
	first := rules[0].DefaultOptions
	if first.RouteOptions.Outbound != "node1_out_warp" || len(first.Inbound) != 1 || first.Inbound[0] != "node1" {
		t.Fatal(first)
	}
	if rules[1].DefaultOptions.RouteOptions.Outbound != "node1_out_direct" {
		t.Fatal("direct is the node's own direct outbound")
	}
}
