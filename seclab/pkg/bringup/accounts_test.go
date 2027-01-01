package bringup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCredentialOutput(t *testing.T) {
	t.Parallel()

	t.Run("all key value lines", func(t *testing.T) {
		creds, err := parseCredentialOutput("user=admin\npassword=secret\n")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"user": "admin", "password": "secret"}, creds)
	})

	t.Run("last line is the password", func(t *testing.T) {
		creds, err := parseCredentialOutput("Creating user\nS3cret!\n")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"password": "S3cret!"}, creds)
	})

	t.Run("empty lines are ignored", func(t *testing.T) {
		creds, err := parseCredentialOutput("\nuser=root\n\n")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"user": "root"}, creds)
	})

	t.Run("mixed output falls back to last line", func(t *testing.T) {
		creds, err := parseCredentialOutput("this sentence has no key\nbut=this is a pair\n")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"password": "but=this is a pair"}, creds)
	})

	t.Run("no output is an error", func(t *testing.T) {
		_, err := parseCredentialOutput("\n  \n")
		require.Error(t, err)
	})

	t.Run("numeric first character is not a key", func(t *testing.T) {
		_, err := parseCredentialOutput("1password=x\n")
		require.NoError(t, err, "falls back to last line, not key parsing")
	})
}

func TestAccountsExecThroughCompose(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	detail, err := env.ex.stepAccounts(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "1 accounts")

	var exec string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "exec -T 'app' sh -c './scripts/make-admin.sh'") {
			exec = rec
		}
	}
	require.NotEmpty(t, exec)
	assert.Contains(t, exec, "cd /lab/src && docker compose -f 'compose.yaml' -p 'myapp' exec -T 'app'")

	state, err := runstate.LoadRun(env.runDir)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"user": "admin", "password": "secret"}, state.Credentials["admin"])
}

func TestAccountsSkipsWhenNone(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Accounts = nil
	})
	_, err := env.ex.stepAccounts(t.Context(), &stepLog{})
	require.ErrorIs(t, err, errSkipped)
}

func TestAccountsFailureFailsStep(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.accountExit = 3

	_, err := env.ex.stepAccounts(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "account admin")
}

func TestAccountsNoCredentialOutputFails(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.accountOutput = "\n"

	_, err := env.ex.stepAccounts(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no credential output")
}

func TestCredentialsStoredPrivate(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	info, err := os.Stat(filepath.Join(env.runDir, "run.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "credentials live in run.json")
}
