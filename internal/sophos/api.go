package sophos

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// API reads the firewall's XML API (Administration > API access, off by
// default). It only ever builds <Get> requests for the tags in readTags,
// so even an API user with write rights can't change anything through it.
type API struct {
	URL      string // https://<firewall>:4444, the web admin port
	User     string
	Password string
	HTTP     *http.Client
}

// readTags are the only things the watch asks for.
var readTags = map[string]bool{"Interface": true, "BackupRestore": true}

// Record is one entity, flattened: "Name", "ScheduleBackup/BackupMode", ...
type Record map[string]string

// node is any XML element, kept as a tree.
type node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Text    string     `xml:",chardata"`
	Kids    []node     `xml:",any"`
}

func (n node) find(name string) *node {
	for i := range n.Kids {
		if n.Kids[i].XMLName.Local == name {
			return &n.Kids[i]
		}
	}
	return nil
}

func (n node) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func flatten(n node, prefix string, out Record) {
	for _, k := range n.Kids {
		p := prefix + k.XMLName.Local
		if len(k.Kids) == 0 {
			if _, dup := out[p]; !dup {
				out[p] = strings.TrimSpace(k.Text)
			}
			continue
		}
		flatten(k, p+"/", out)
	}
}

func esc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// APIError is the firewall saying no, in words that say what to change.
type APIError struct {
	Code string
	Msg  string
}

func (e *APIError) Error() string { return e.Msg }

func codeError(code, text string) error {
	switch code {
	case "532":
		return &APIError{code, "the firewall's API is off: turn it on under Administration > API access"}
	case "534":
		return &APIError{code, "the firewall refused this machine: add its address to Allowed IP hosts under Administration > API access"}
	case "535":
		return &APIError{code, "the firewall refused the API user or password"}
	case "599":
		return &APIError{code, "the API user's profile can't read this: give it Read-only on that area"}
	}
	return &APIError{code, fmt.Sprintf("the firewall's API answered %s %s", code, strings.TrimSpace(text))}
}

// Get asks for every record of one tag. version is the API version the
// firewall reports (e.g. "2105.1" on SFOS 21.5).
func (a *API) Get(ctx context.Context, tag string) (recs []Record, version string, err error) {
	if !readTags[tag] {
		return nil, "", fmt.Errorf("sophos: %s isn't on the read list", tag)
	}
	body := "<Request><Login><Username>" + esc(a.User) + "</Username><Password>" + esc(a.Password) + "</Password></Login>" +
		"<Get><" + tag + "/></Get></Request>"
	form := url.Values{"reqxml": {body}}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(a.URL, "/")+"/webconsole/APIController", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := a.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("the firewall's API isn't answering: %v", scrub(err.Error(), a.Password))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == 403 {
		return nil, "", codeError("534", "")
	}
	if resp.StatusCode != 200 {
		return nil, "", fmt.Errorf("the firewall's API answered HTTP %d", resp.StatusCode)
	}
	var root node
	if err := xml.Unmarshal(raw, &root); err != nil {
		return nil, "", fmt.Errorf("the firewall's API sent something that isn't XML: %v", err)
	}
	version = root.attr("APIVersion")
	if l := root.find("Login"); l != nil {
		if st := l.find("status"); st != nil && (strings.Contains(strings.ToLower(st.Text), "fail") || strings.Contains(strings.ToLower(st.Text), "invalid")) {
			return nil, version, codeError("535", st.Text)
		}
	}
	if st := root.find("Status"); st != nil {
		if c := st.attr("code"); c != "" && c != "200" && c != "216" {
			return nil, version, codeError(c, st.Text)
		}
	}
	for _, k := range root.Kids {
		if k.XMLName.Local != tag {
			continue
		}
		if len(k.Kids) == 1 && k.Kids[0].XMLName.Local == "Status" {
			continue // "no records" or a per-record error
		}
		r := Record{}
		flatten(k, "", r)
		recs = append(recs, r)
	}
	return recs, version, nil
}

func scrub(s, secret string) string {
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[SECRET]")
		s = strings.ReplaceAll(s, url.QueryEscape(secret), "[SECRET]")
	}
	return s
}
