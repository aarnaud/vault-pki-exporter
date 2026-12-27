package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
)

func TestAuthApprole(t *testing.T) {
	for _, tc := range []struct{ name, mount, wantPath string }{
		{"default mount", "", "/v1/auth/approle/login"},
		{"custom mount", "custom", "/v1/auth/custom/login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if r.URL.Path != tc.wantPath {
					t.Errorf("login path = %s, want %s", r.URL.Path, tc.wantPath)
				}
				if body["role_id"] != "my-role" || body["secret_id"] != "my-secret" {
					t.Errorf("unexpected credentials: %v", body)
				}
				_, _ = w.Write([]byte(`{"auth":{"client_token":"approle-token"}}`))
			}))
			defer server.Close()

			t.Setenv("VAULT_AUTH_MOUNT", tc.mount)
			t.Setenv("VAULT_ROLE_ID", "my-role")
			t.Setenv("VAULT_SECRET_ID", "my-secret")

			config := vaultapi.DefaultConfig()
			config.Address = server.URL
			client, err := vaultapi.NewClient(config)
			if err != nil {
				t.Fatal(err)
			}
			client.ClearToken()

			wrapper := ClientWrapper{Client: client}
			wrapper.authApprole()
			if got := client.Token(); got != "approle-token" {
				t.Errorf("token = %q, want approle-token", got)
			}
		})
	}
}
