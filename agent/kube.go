//go:build linux

package main

// Reading the rules straight from the Kubernetes API.
//
// A ConfigMap mounted as files reaches a pod only after the kubelet's next
// refresh, which took between 9 and 61 seconds when it was measured for this
// project. Watching the ConfigMap through the API delivers a change at once.
// The agent needs permission for one thing: get, list and watch on the one
// ConfigMap that holds the rules.
//
// This uses plain HTTPS and the pod's own service account, with no client
// library, to keep the agent small.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// configMap is the part of a ConfigMap the agent reads.
type configMap struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
}

// ruleWatch follows one ConfigMap and remembers its latest content.
type ruleWatch struct {
	namespace, name string
	client          *http.Client
	base            string // https://host:port

	mu      sync.Mutex
	data    map[string]string
	have    bool          // data has been read at least once
	changed chan struct{} // receives a value whenever data changes
}

func newRuleWatch(ref string) (*ruleWatch, error) {
	namespace, name, ok := strings.Cut(ref, "/")
	if !ok || namespace == "" || name == "" {
		return nil, fmt.Errorf("%q is not of the form namespace/name", ref)
	}
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set; is this a pod?")
	}
	ca, err := os.ReadFile(serviceAccountDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("no certificate found in %s/ca.crt", serviceAccountDir)
	}
	return &ruleWatch{
		namespace: namespace,
		name:      name,
		base:      "https://" + net.JoinHostPort(host, port),
		client:    &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
		changed:   make(chan struct{}, 1),
	}, nil
}

// get sends one request with the service account's current token. The token
// file is read every time because the kubelet replaces it before it expires.
func (w *ruleWatch) get(query url.Values) (*http.Response, error) {
	token, err := os.ReadFile(serviceAccountDir + "/token")
	if err != nil {
		return nil, err
	}
	// Asking for a list filtered to the one name, rather than for the object
	// itself, lets the same permission cover reading and watching.
	query.Set("fieldSelector", "metadata.name="+w.name)
	req, err := http.NewRequest("GET", w.base+"/api/v1/namespaces/"+w.namespace+"/configmaps?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("the API server answered %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return resp, nil
}

func (w *ruleWatch) set(data map[string]string) {
	w.mu.Lock()
	w.data, w.have = data, true
	w.mu.Unlock()
	select {
	case w.changed <- struct{}{}:
	default: // a notice is already waiting
	}
}

// readOnce reads the ConfigMap and returns the version to watch from.
func (w *ruleWatch) readOnce() (string, error) {
	resp, err := w.get(url.Values{})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var list struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []configMap `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", err
	}
	if len(list.Items) == 0 {
		return "", fmt.Errorf("ConfigMap %s/%s does not exist", w.namespace, w.name)
	}
	w.set(list.Items[0].Data)
	return list.Metadata.ResourceVersion, nil
}

// run reads the ConfigMap, then follows its changes for as long as the agent
// lives. After any error it waits a second and starts again from a fresh read.
func (w *ruleWatch) run() {
	for {
		version, err := w.readOnce()
		if err == nil {
			err = w.follow(version)
		}
		if err != nil {
			log.Printf("rules: watching ConfigMap %s/%s: %v; trying again", w.namespace, w.name, err)
		}
		time.Sleep(time.Second)
	}
}

// follow receives changes until the server ends the stream.
func (w *ruleWatch) follow(version string) error {
	resp, err := w.get(url.Values{"watch": {"1"}, "resourceVersion": {version}, "timeoutSeconds": {"300"}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	events := json.NewDecoder(resp.Body)
	for {
		var event struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := events.Decode(&event); err != nil {
			if err == io.EOF {
				return nil // the server ends every watch after a while
			}
			return err
		}
		switch event.Type {
		case "ADDED", "MODIFIED":
			var cm configMap
			if err := json.Unmarshal(event.Object, &cm); err != nil {
				return err
			}
			w.set(cm.Data)
		case "DELETED":
			log.Printf("rules: ConfigMap %s/%s was deleted; the loaded rules stay in force", w.namespace, w.name)
		default: // "ERROR", or something newer than this code
			return fmt.Errorf("watch event %s: %s", event.Type, strings.TrimSpace(string(event.Object)))
		}
	}
}

// rules returns the latest content as a rule list, in the same form as
// readRules does for a directory.
func (w *ruleWatch) rules() (rules []Rule, seen string, err error) {
	w.mu.Lock()
	data, have := w.data, w.have
	w.mu.Unlock()
	if !have {
		return nil, "", fmt.Errorf("ConfigMap %s/%s has not been read yet", w.namespace, w.name)
	}
	for name, expr := range data {
		if expr = strings.TrimSpace(expr); expr != "" {
			rules = append(rules, Rule{Name: name, Expr: expr})
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	return rules, signature(rules), nil
}
