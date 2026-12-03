// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for "not" over a branch whose fields the event does not have.

package sigma

import "testing"

func TestNotOverAbsentFieldsIsTrue(t *testing.T) {
	tree := mustTree(t, `
title: selection and not filter
detection:
  selection:
    Image|endswith: /whoami
  filter:
    ParentImage|endswith: /bash
  condition: selection and not filter
`)
	for _, c := range []struct {
		name   string
		fields map[string]interface{}
		want   bool
	}{
		{"filter field absent", map[string]interface{}{"Image": "/usr/bin/whoami"}, true},
		{"filter field present, filter matches", map[string]interface{}{"Image": "/usr/bin/whoami", "ParentImage": "/bin/bash"}, false},
		{"filter field present, filter does not match", map[string]interface{}{"Image": "/usr/bin/whoami", "ParentImage": "/usr/sbin/sshd"}, true},
		{"selection does not match", map[string]interface{}{"Image": "/usr/bin/ls"}, false},
		{"selection field absent", map[string]interface{}{"ParentImage": "/usr/sbin/sshd"}, false},
	} {
		if got := matches(t, tree, loadEvent{fields: c.fields}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNotOverAbsentKeywordsIsTrue(t *testing.T) {
	tree := mustTree(t, `
title: selection and not keywords
detection:
  selection:
    Image|endswith: /whoami
  noise:
    - harmless
  condition: selection and not noise
`)
	e := loadEvent{fields: map[string]interface{}{"Image": "/usr/bin/whoami"}} // no keywords at all
	if !matches(t, tree, e) {
		t.Error("negated keyword list on an event without keywords must not block the rule")
	}
	e.kw = []string{"harmless noise"}
	if matches(t, tree, e) {
		t.Error("negated keyword list that matches must block the rule")
	}
}

func TestNotWithOrAndAllOf(t *testing.T) {
	tree := mustTree(t, `
title: not inside other operators
detection:
  selection:
    Image|endswith: /whoami
  filter_a:
    ParentImage|endswith: /bash
  filter_b:
    User: root
  condition: selection and not 1 of filter_*
`)
	for _, c := range []struct {
		name   string
		fields map[string]interface{}
		want   bool
	}{
		{"both filters absent", map[string]interface{}{"Image": "/usr/bin/whoami"}, true},
		{"one filter matches", map[string]interface{}{"Image": "/usr/bin/whoami", "User": "root"}, false},
		{"neither filter matches", map[string]interface{}{"Image": "/usr/bin/whoami", "User": "bob", "ParentImage": "/sbin/init"}, true},
	} {
		if got := matches(t, tree, loadEvent{fields: c.fields}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
