package main

import (
	"net/http"
	"testing"

	"github.com/alecthomas/assert/v2"
	"github.com/superfly/ssokenizer/oauth2"
	xoauth2 "golang.org/x/oauth2"
)

func workosProvider(t *testing.T, extra string) *oauth2.Provider {
	t.Helper()

	c := NewConfig()
	assert.NoError(t, UnmarshalConfig(&c, []byte(`
url: https://ssokenizer.example
seal_key: key
http:
  address: ":8080"
identity_providers:
  workos_auth:
    profile: workos
    client_id: client_123
    client_secret: sk_test_123
    return_url: https://auth.example/workos_auth
    secret_auth:
      bearer: proxy-auth
`+extra)))
	assert.NoError(t, c.validate())

	p, ok := c.providers["workos_auth"].(*oauth2.Provider)
	assert.True(t, ok)
	return p
}

// tokenAllowedFor reports whether tokenizer would send p's sealed token to host.
func tokenAllowedFor(p *oauth2.Provider, host string) bool {
	r, _ := http.NewRequest(http.MethodGet, "http://"+host+"/sso/profile", nil)
	for _, v := range p.Tokenizer.RequestValidators {
		if v.Validate(r) != nil {
			return false
		}
	}
	return true
}

func TestWorkOSProfile(t *testing.T) {
	p := workosProvider(t, "")

	assert.Equal(t, xoauth2.Endpoint{
		AuthURL:   "https://api.workos.com/sso/authorize",
		TokenURL:  "https://api.workos.com/sso/token",
		AuthStyle: xoauth2.AuthStyleInParams,
	}, p.OAuthConfig.Endpoint)
	assert.Equal(t, []string{"organization"}, p.ForwardParams)

	// tokenizer sends the sealed access token to WorkOS's API, not to an unrelated host.
	assert.True(t, tokenAllowedFor(p, "api.workos.com"))
	assert.False(t, tokenAllowedFor(p, "example.com"))
}

func TestWorkOSProfileEndpointsCanBeReplaced(t *testing.T) {
	p := workosProvider(t, `
    auth_url: https://sso.example/authorize
    token_url: http://workos-proxy.internal/sso/token
`)

	assert.Equal(t, "https://sso.example/authorize", p.OAuthConfig.Endpoint.AuthURL)
	assert.Equal(t, "http://workos-proxy.internal/sso/token", p.OAuthConfig.Endpoint.TokenURL)
	assert.Equal(t, xoauth2.AuthStyleInParams, p.OAuthConfig.Endpoint.AuthStyle)

	// tokenizer still sends the token to WorkOS itself, not to a replacement.
	assert.True(t, tokenAllowedFor(p, "api.workos.com"))
	assert.False(t, tokenAllowedFor(p, "workos-proxy.internal"))
}
