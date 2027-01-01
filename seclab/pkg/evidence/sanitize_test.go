package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCleanGuestPath(t *testing.T) {
	t.Parallel()

	t.Run("accepts absolute paths", func(t *testing.T) {
		cleaned, err := CleanGuestPath("/var/log/app//access.log")
		require.NoError(t, err)
		assert.Equal(t, "/var/log/app/access.log", cleaned)
	})

	t.Run("rejects traversal", func(t *testing.T) {
		for _, raw := range []string{
			"/var/log/../etc/shadow",
			"/var/log/../../etc/shadow",
			"/var/log/app/..",
			"/var/../log",
		} {
			_, err := CleanGuestPath(raw)
			require.Error(t, err, raw)
			assert.Contains(t, err.Error(), "escapes the root")
		}
	})

	t.Run("rejects relative paths", func(t *testing.T) {
		_, err := CleanGuestPath("var/log/app")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be absolute")
	})

	t.Run("rejects the root", func(t *testing.T) {
		_, err := CleanGuestPath("/")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not a file")
	})
}

func TestRelUnderRoot(t *testing.T) {
	t.Parallel()

	rel, err := RelUnderRoot("/var/log/app", "/var/log/app/nginx/access.log")
	require.NoError(t, err)
	assert.Equal(t, "nginx/access.log", rel)

	_, err = RelUnderRoot("/var/log/app", "/etc/passwd")
	require.Error(t, err)

	_, err = RelUnderRoot("/var/log/app", "/var/log/app")
	require.Error(t, err, "the root itself is not under the root")
}

func TestConfinedJoin(t *testing.T) {
	t.Parallel()

	hostPath, err := ConfinedJoin("/run/dir/evidence/artifacts", "app/access.log")
	require.NoError(t, err)
	assert.Equal(t, "/run/dir/evidence/artifacts/app/access.log", hostPath)

	for _, rel := range []string{"../escape", "app/../../escape", ".."} {
		_, err := ConfinedJoin("/run/dir/evidence/artifacts", rel)
		require.Error(t, err, rel)
		assert.Contains(t, err.Error(), "escapes the base")
	}
}

func TestRejectHostSymlinks(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "app"), 0o755))

	t.Run("plain path passes", func(t *testing.T) {
		require.NoError(t, RejectHostSymlinks(root, filepath.Join(root, "app", "log.txt")))
	})

	t.Run("symlink component is rejected", func(t *testing.T) {
		require.NoError(t, os.Symlink("/etc", filepath.Join(root, "app", "etc")))
		err := RejectHostSymlinks(root, filepath.Join(root, "app", "etc", "shadow"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink component")
	})

	t.Run("symlinked root component is rejected", func(t *testing.T) {
		require.NoError(t, os.Symlink("/etc", filepath.Join(root, "link")))
		err := RejectHostSymlinks(root, filepath.Join(root, "link", "passwd"))
		require.Error(t, err)
	})

	t.Run("path outside the root is rejected", func(t *testing.T) {
		err := RejectHostSymlinks(root, "/etc/passwd")
		require.Error(t, err)
	})
}

func TestRedactorPatterns(t *testing.T) {
	t.Parallel()

	r := NewRedactor(nil)
	cases := []struct{ name, in, want, gone string }{
		{"bearer", "Authorization: Bearer abc.def123", "[redacted:bearer]", "abc.def123"},
		{"jwt", "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36Q sig", "sig", ""},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\nnext", "next", "MIIabc"},
		{"apikey", "api_key = hunter2", "[redacted:api_key]", "hunter2"},
		{"aws", "id AKIAIOSFODNN7EXAMPLE done", "done", "AKIAIOSFODNN7EXAMPLE"},
		{"cookie", "Set-Cookie: session=xyz123; Path=/", "[redacted:cookie]", "xyz123"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := string(r.Redact([]byte(tc.in)))
			if tc.want != "" {
				assert.Contains(t, out, tc.want)
			}
			if tc.gone != "" {
				assert.NotContains(t, out, tc.gone)
			}
		})
	}
}

func TestRedactorMixedBinaryAndText(t *testing.T) {
	t.Parallel()

	r := NewRedactor([]string{"hunter2"})
	// The binary line passes through and the text line after it is still
	// rewritten, known-secret literal first.
	mixed := append([]byte{0, 1, 2}, []byte("\napi_key=hunter2\n")...)
	out := string(r.Redact(mixed))
	assert.Contains(t, out, "\x00\x01\x02", "the binary line passes through")
	assert.NotContains(t, out, "hunter2", "the text line is still redacted")
	assert.Contains(t, out, "api_key=[redacted:secret]")

	// A binary line with no newline is the whole chunk and passes through.
	binary := append([]byte{0, 1, 2}, []byte("api_key=hunter2")...)
	assert.Equal(t, binary, r.Redact(binary))
}

func TestRedactorKeyPrefixes(t *testing.T) {
	t.Parallel()

	r := NewRedactor(nil)
	for _, in := range []string{
		"ADMIN_PASSWORD=hunter2", "db.password: hunter2", "my_token=hunter2", "client_secret=hunter2",
	} {
		assert.NotContains(t, string(r.Redact([]byte(in))), "hunter2", in)
	}
	// The key must be followed by an assignment, so these stay.
	for _, in := range []string{"the password field", "tokenizer=split", "password_hint=shown"} {
		assert.Contains(t, string(r.Redact([]byte(in))), in, in)
	}
}

func TestStreamRedactorHoldsPartialLine(t *testing.T) {
	t.Parallel()

	r := NewRedactor(nil)
	s := NewStreamRedactor(r)

	// The first complete line flows out; the partial bearer line is held
	// and only released, redacted, once the second chunk completes it.
	var got []byte
	got = append(got, s.Redact([]byte("GET / HTTP/1.1\nAuthorization: Bearer abc.def"))...)
	assert.Equal(t, "GET / HTTP/1.1\n", string(got))
	got = append(got, s.Redact([]byte("123\n"))...)
	assert.NotContains(t, string(got), "abc.def123")
	assert.Contains(t, string(got), "[redacted:bearer]")

	// A trailing partial line is released by Flush.
	s = NewStreamRedactor(NewRedactor([]string{"hunter2"}))
	got = s.Redact([]byte("api_key=hunter2\nnext"))
	assert.NotContains(t, string(got), "hunter2")
	assert.Equal(t, "next", string(s.Flush()), "the trailing partial line is released")

	// An unterminated PEM block is held until END.
	s = NewStreamRedactor(r)
	assert.Empty(t, s.Redact([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n")))
	assert.Contains(t, string(s.Redact([]byte("-----END RSA PRIVATE KEY-----\n"))), "[redacted:pem]")
}

func TestRedactorKnownSecrets(t *testing.T) {
	t.Parallel()

	// Min length keeps a 1-3 char value from clobbering every matching sequence.
	r := NewRedactor([]string{"", "s3cr3t-password", "short", "ab", "secretpw"})
	out := string(r.Redact([]byte("login: s3cr3t-password retry: short ab secretpw done")))
	assert.Contains(t, out, "[redacted:secret]")
	assert.NotContains(t, out, "s3cr3t-password")
	assert.NotContains(t, out, "secretpw", "the 8-char secret is replaced")
	assert.Contains(t, out, "short", "below the minimum length the literal is kept")
	assert.Contains(t, out, "ab", "below the minimum length the literal is kept")
	assert.Contains(t, out, "login:")
}
