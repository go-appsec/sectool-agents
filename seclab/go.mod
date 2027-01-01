module github.com/go-appsec/sectool-agents/seclab

go 1.26.0

replace github.com/go-appsec/sectool-agents/secagent => ../secagent

require (
	github.com/go-analyze/bulk v0.1.6
	github.com/go-appsec/sectool-agents/secagent v0.0.0-00010101000000-000000000000
	github.com/pkg/sftp v1.13.13
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.62.0
	golang.org/x/term v0.49.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/google/jsonschema-go v0.4.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jentfoo/ajent/llm v0.0.3 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/mark3labs/mcp-go v1.10.0 // indirect
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.2 // indirect
	github.com/spf13/cast v1.7.1 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/image v0.45.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.14.0 // indirect
)
