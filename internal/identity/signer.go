package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

type Subject struct {
	Audience              string
	Subject               string
	SessionID             string
	DisplayName           string
	OrganizationID        string
	Roles                 []string
	Entitlements          []string
	AuthenticationTime    time.Time
	AuthenticationMethods []string
}

type Signer struct {
	privateKey jwk.Key
	publicKeys jwk.Set
	issuer     string
	ttl        time.Duration
}

func NewSigner(issuer, keyID, keyFile string, ttl time.Duration) (*Signer, error) {
	var raw *rsa.PrivateKey
	var err error
	if keyFile == "" {
		raw, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		raw, err = loadPrivateKey(keyFile)
	}
	if err != nil {
		return nil, err
	}
	if err := raw.Validate(); err != nil {
		return nil, fmt.Errorf("validate signing key: %w", err)
	}

	privateKey, err := jwk.Import(raw)
	if err != nil {
		return nil, fmt.Errorf("create private JWK: %w", err)
	}
	if err := privateKey.Set(jwk.KeyIDKey, keyID); err != nil {
		return nil, fmt.Errorf("set JWK key ID: %w", err)
	}
	if err := privateKey.Set(jwk.AlgorithmKey, jwa.RS256()); err != nil {
		return nil, fmt.Errorf("set JWK algorithm: %w", err)
	}
	if err := privateKey.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, fmt.Errorf("set JWK usage: %w", err)
	}

	privateSet := jwk.NewSet()
	if err := privateSet.AddKey(privateKey); err != nil {
		return nil, fmt.Errorf("add private JWK: %w", err)
	}
	publicKeys, err := jwk.PublicSetOf(privateSet)
	if err != nil {
		return nil, fmt.Errorf("derive public JWKS: %w", err)
	}
	return &Signer{
		privateKey: privateKey,
		publicKeys: publicKeys,
		issuer:     issuer,
		ttl:        ttl,
	}, nil
}

func (s *Signer) Issue(subject Subject, now time.Time) (string, error) {
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	if subject.Roles == nil {
		subject.Roles = []string{}
	}
	if subject.Entitlements == nil {
		subject.Entitlements = []string{}
	}
	token := jwt.New()
	claims := map[string]any{
		jwt.IssuerKey:     s.issuer,
		jwt.AudienceKey:   subject.Audience,
		jwt.SubjectKey:    subject.Subject,
		"sid":             subject.SessionID,
		"name":            subject.DisplayName,
		"org_id":          subject.OrganizationID,
		"roles":           subject.Roles,
		"entitlements":    subject.Entitlements,
		"auth_time":       subject.AuthenticationTime.Unix(),
		"amr":             subject.AuthenticationMethods,
		jwt.JwtIDKey:      jti,
		jwt.IssuedAtKey:   now,
		jwt.NotBeforeKey:  now.Add(-5 * time.Second),
		jwt.ExpirationKey: now.Add(s.ttl),
	}
	for name, value := range claims {
		if err := token.Set(name, value); err != nil {
			return "", fmt.Errorf("set identity claim %q: %w", name, err)
		}
	}

	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "sg-identity+jwt"); err != nil {
		return "", fmt.Errorf("set identity token type: %w", err)
	}
	signed, err := jwt.Sign(
		token,
		jwt.WithKey(jwa.RS256(), s.privateKey, jws.WithProtectedHeaders(headers)),
	)
	if err != nil {
		return "", fmt.Errorf("sign identity token: %w", err)
	}
	return string(signed), nil
}

// AccessToken describes an RFC 9068 access token minted for a registered OAuth
// client. It is intentionally a distinct type from Subject: access tokens must
// never be interchangeable with the gateway identity assertion, which is why
// they are signed with a different JWS type header ("at+jwt").
type AccessToken struct {
	Audience       string
	Subject        string
	SessionID      string
	ClientID       string
	Scope          string
	DisplayName    string
	OrganizationID string
	Roles          []string
	Entitlements   []string
	TTL            time.Duration
}

// IssueAccessToken signs an OAuth 2.0 access token. A non-positive TTL falls
// back to the signer's configured identity token TTL.
func (s *Signer) IssueAccessToken(access AccessToken, now time.Time) (string, error) {
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	ttl := access.TTL
	if ttl <= 0 {
		ttl = s.ttl
	}
	token := jwt.New()
	claims := map[string]any{
		jwt.IssuerKey:     s.issuer,
		jwt.AudienceKey:   access.Audience,
		jwt.SubjectKey:    access.Subject,
		"sid":             access.SessionID,
		"client_id":       access.ClientID,
		"scope":           access.Scope,
		"name":            access.DisplayName,
		"org_id":          access.OrganizationID,
		"roles":           access.Roles,
		"entitlements":    access.Entitlements,
		jwt.JwtIDKey:      jti,
		jwt.IssuedAtKey:   now,
		jwt.NotBeforeKey:  now.Add(-5 * time.Second),
		jwt.ExpirationKey: now.Add(ttl),
	}
	for name, value := range claims {
		if err := token.Set(name, value); err != nil {
			return "", fmt.Errorf("set access token claim %q: %w", name, err)
		}
	}

	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "at+jwt"); err != nil {
		return "", fmt.Errorf("set access token type: %w", err)
	}
	signed, err := jwt.Sign(
		token,
		jwt.WithKey(jwa.RS256(), s.privateKey, jws.WithProtectedHeaders(headers)),
	)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return string(signed), nil
}

func (s *Signer) JWKS() jwk.Set {
	return s.publicKeys
}

// VerifyAccessToken validates an RS256 OAuth access token ("at+jwt") signed
// by this issuer and extracts its claims.
func (s *Signer) VerifyAccessToken(raw string, now time.Time) (AccessToken, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) == 0 {
		return AccessToken{}, errors.New("invalid access token")
	}
	typ, _ := msg.Signatures()[0].ProtectedHeaders().Type()
	if typ != "at+jwt" {
		return AccessToken{}, errors.New("invalid access token type")
	}

	parsed, err := jwt.Parse(
		[]byte(raw),
		jwt.WithKeySet(s.publicKeys),
		jwt.WithIssuer(s.issuer),
		jwt.WithClock(jwt.ClockFunc(func() time.Time { return now })),
	)
	if err != nil {
		return AccessToken{}, fmt.Errorf("verify access token: %w", err)
	}

	subject, ok := parsed.Subject()
	if !ok || subject == "" {
		return AccessToken{}, errors.New("missing access token subject")
	}
	var out AccessToken
	out.Subject = subject
	if aud, ok := parsed.Audience(); ok && len(aud) > 0 {
		out.Audience = aud[0]
	}
	_ = parsed.Get("sid", &out.SessionID)
	_ = parsed.Get("client_id", &out.ClientID)
	_ = parsed.Get("scope", &out.Scope)
	_ = parsed.Get("name", &out.DisplayName)
	_ = parsed.Get("org_id", &out.OrganizationID)
	_ = parsed.Get("roles", &out.Roles)
	_ = parsed.Get("entitlements", &out.Entitlements)
	return out, nil
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.New("signing key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("signing key must be PKCS#1 or PKCS#8 RSA")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("signing key is not RSA")
	}
	return key, nil
}

func randomID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}
