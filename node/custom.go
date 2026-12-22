package node

import (
	"context"
	"fmt"
	"log"
	"reflect"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"

	"github.com/xmplusdev/xmbox/api"
)

// customSet is what a node has added from the panel.
type customSet struct {
	outbounds map[string]string // tag in sing-box -> the JSON it was built from
	rules     []adapter.Rule
}

type customOutbound struct {
	source  string
	options option.Outbound
}

// Several nodes share one sing-box, so each node's copy of an outbound carries the node's tag.
func customOutboundTag(nodeTag, tag string) string { return nodeTag + "_out_" + tag }

// renameRef gives a reference, in either form, the node's own tag.
func renameRef(v any, tags map[string]string) any {
	switch ref := v.(type) {
	case string:
		if to := tags[ref]; to != "" {
			return to
		}
	case map[string]any:
		if name, ok := ref["tag"].(string); ok && tags[name] != "" {
			ref["tag"] = tags[name]
		}
	}
	return v
}
// buildCustomRouting turns the panel's outbounds and rules into sing-box options, for one node. Rules only match the
// node's own inbound. "direct" is a direct outbound of the node's own. Anything sing-box will not take is left out
// and reported, so that one mistake does not stop the rest.
func buildCustomRouting(ctx context.Context, nodeTag string, custom api.CustomRouting) (outbounds []customOutbound, rules []option.Rule, problems []error) {
	tags := map[string]string{}
	var parsed []map[string]any
	for _, raw := range custom.Outbounds {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			problems = append(problems, fmt.Errorf("outbound: %w", err))
			continue
		}
		tag, _ := m["tag"].(string)
		if tag == "" || tag == "direct" || tag == "block" || tags[tag] != "" {
			problems = append(problems, fmt.Errorf("outbound with a missing, repeated or reserved tag %q", tag))
			continue
		}
		tags[tag] = customOutboundTag(nodeTag, tag)
		parsed = append(parsed, m)
	}
	var targets []map[string]any
	for _, raw := range custom.Rules {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			problems = append(problems, fmt.Errorf("route rule: %w", err))
			continue
		}
		targets = append(targets, m)
		if m["outbound"] == "direct" && tags["direct"] == "" {
			tags["direct"] = customOutboundTag(nodeTag, "direct")
			parsed = append(parsed, map[string]any{"type": "direct", "tag": "direct"})
		}
	}

	built := map[string]bool{}
	for _, m := range parsed {
		name := m["tag"].(string)
		// an outbound may dial through, or choose among, others of them
		/*if to, ok := m["detour"].(string); ok && tags[to] != "" {
			m["detour"] = tags[to]
		}
		if members, ok := m["outbounds"].([]any); ok {
			for i, member := range members {
				if to, ok := member.(string); ok && tags[to] != "" {
					members[i] = tags[to]
				}
			}
		}
		if to, ok := m["default"].(string); ok && tags[to] != "" {
			m["default"] = tags[to]
		}*/
		for _, key := range []string{"detour", "default"} {
			if v, ok := m[key]; ok {
				m[key] = renameRef(v, tags)
			}
		}
		if members, ok := m["outbounds"].([]any); ok {
			for i, member := range members {
				members[i] = renameRef(member, tags)
			}
		}
		m["tag"] = tags[name]
		raw, err := json.Marshal(m)
		if err == nil {
			var options option.Outbound
			if err = json.UnmarshalContext(ctx, raw, &options); err == nil {
				outbounds = append(outbounds, customOutbound{string(raw), options})
				built[tags[name]] = true
				continue
			}
		}
		problems = append(problems, fmt.Errorf("outbound %q: %w", name, err))
	}

	for i, m := range targets {
		target, _ := m["outbound"].(string)
		if !built[tags[target]] {
			problems = append(problems, fmt.Errorf("route rule %d: no outbound %q on this node", i+1, target))
			continue
		}
		delete(m, "type")
		m["action"], m["outbound"], m["inbound"] = "route", tags[target], []string{nodeTag}
		raw, err := json.Marshal(m)
		if err == nil {
			var rule option.Rule
			if err = json.UnmarshalContext(ctx, raw, &rule); err == nil {
				rules = append(rules, rule)
				continue
			}
		}
		problems = append(problems, fmt.Errorf("route rule %d: %w", i+1, err))
	}
	return outbounds, rules, problems
}

// ApplyCustomRouting makes the node's custom outbounds and routes match the panel's. The rules are appended again
// every time, so that they stay behind the blocking rules; an outbound is only replaced when it changed.
func (m *Manager) ApplyCustomRouting(tag string, custom api.CustomRouting) error {
	m.customMu.Lock()
	defer m.customMu.Unlock()

	old := m.custom[tag]
	if old == nil && len(custom.Outbounds) == 0 {
		return nil
	}
	if old == nil {
		old = &customSet{outbounds: map[string]string{}}
	}
	ctx := m.coreInstance.GetCtx()
	outbounds, rules, problems := buildCustomRouting(ctx, tag, custom)

	// the old rules go first, so that none is left pointing at an outbound being replaced
	if err := m.swapCustomRules(old.rules, nil); err != nil {
		return err
	}
	next := &customSet{outbounds: map[string]string{}}
	m.custom[tag] = next

	wanted := map[string]string{}
	for _, o := range outbounds {
		wanted[o.options.Tag] = o.source
	}
	for t, source := range old.outbounds {
		if wanted[t] == source {
			next.outbounds[t] = source
			continue
		}
		if err := m.removeOutbound(t); err != nil {
			problems = append(problems, fmt.Errorf("remove outbound %s: %w", t, err))
		}
	}
	for i := range outbounds {
		o := &outbounds[i]
		if _, have := next.outbounds[o.options.Tag]; have {
			continue
		}
		if err := m.addOutbound(&o.options); err != nil {
			problems = append(problems, err)
			continue
		}
		next.outbounds[o.options.Tag] = o.source
	}

	var fresh []adapter.Rule
	for i, options := range rules {
		if _, ok := next.outbounds[options.DefaultOptions.RouteOptions.Outbound.Tag]; !ok {
			continue // its outbound did not start; that was reported above
		}
		rule, err := R.NewRule(ctx, m.coreInstance.GetLogFactory().Logger(), options, true)
		if err == nil {
			err = rule.Start()
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("route rule %d: %w", i+1, err))
			continue
		}
		fresh = append(fresh, rule)
	}
	if err := m.swapCustomRules(nil, fresh); err != nil {
		return err
	}
	next.rules = fresh

	for _, p := range problems {
		log.Printf("%s custom routing: %v", tag, p)
	}
	if len(next.outbounds) > 0 {
		log.Printf("%s custom routing: %d outbounds, %d rules", tag, len(next.outbounds), len(next.rules))
	}
	return nil
}

// swapCustomRules takes drop out of the router and appends add, in one swap.
func (m *Manager) swapCustomRules(drop, add []adapter.Rule) error {
	if len(drop) == 0 && len(add) == 0 {
		return nil
	}
	rulesField, err := routerRulesField(m.coreInstance.GetBox().Router())
	if err != nil {
		return err
	}
	m.rulesMu.Lock()
	gone := map[adapter.Rule]bool{}
	for _, r := range drop {
		gone[r] = true
	}
	current := rulesField.Interface().([]adapter.Rule)
	updated := make([]adapter.Rule, 0, len(current)+len(add))
	for _, r := range current {
		if !gone[r] {
			updated = append(updated, r)
		}
	}
	rulesField.Set(reflect.ValueOf(append(updated, add...)))
	m.rulesMu.Unlock()
	for _, r := range drop {
		closeRule(r)
	}
	return nil
}

// RemoveCustomRouting takes away everything ApplyCustomRouting added for a node.
func (m *Manager) RemoveCustomRouting(tag string) error {
	m.customMu.Lock()
	defer m.customMu.Unlock()
	set := m.custom[tag]
	if set == nil {
		return nil
	}
	delete(m.custom, tag)
	first := m.swapCustomRules(set.rules, nil)
	for t := range set.outbounds {
		if err := m.removeOutbound(t); err != nil && first == nil {
			first = err
		}
	}
	return first
}