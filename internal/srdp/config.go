package srdp

import (
	"encoding/json"
	"os"
)

// Config is the optional JSON config shared by srdp-server and srdp-client.
// Command-line flags always override it.
type Config struct {
	Listen     string   `json:"listen,omitempty"`   // server: address to listen on
	Target     string   `json:"target,omitempty"`   // server: backend RDP address
	AllowCN    []string `json:"allow_cn,omitempty"` // server: allowed client CNs
	AllowFP    []string `json:"allow_fp,omitempty"` // server: allowed client fingerprints (hex)
	Log        string   `json:"log,omitempty"`
	CA         string   `json:"ca,omitempty"`
	Cert       string   `json:"cert,omitempty"`
	Key        string   `json:"key,omitempty"`
	Server     string   `json:"server,omitempty"`      // client: host:port of the SRDP server
	ServerName string   `json:"server_name,omitempty"` // client: name/IP in the server cert
	Local      string   `json:"local,omitempty"`       // client: local listener for mstsc
}

// LoadConfig reads a JSON config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	return &c, json.Unmarshal(b, &c)
}
