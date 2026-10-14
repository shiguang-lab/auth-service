package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/shiguanglab/auth-service/internal/secure"
)

type RedisStore struct {
	client      *redis.Client
	keyPrefix   string
	absoluteTTL time.Duration
	codec       *secure.Codec
}

func NewRedisStore(options *redis.Options, keyPrefix string, absoluteTTL time.Duration, encryptionKey []byte) (*RedisStore, error) {
	if options == nil {
		return nil, errors.New("redis options are required")
	}
	if absoluteTTL <= 0 {
		return nil, errors.New("absolute session TTL must be positive")
	}
	keyPrefix = strings.TrimSpace(keyPrefix)
	if keyPrefix == "" {
		keyPrefix = "auth:session:"
	}
	codec, err := secure.NewCodec(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("initialize session encryption: %w", err)
	}
	return &RedisStore{
		client:      redis.NewClient(options),
		keyPrefix:   keyPrefix,
		absoluteTTL: absoluteTTL,
		codec:       codec,
	}, nil
}

func (s *RedisStore) Get(ctx context.Context, id string) (Session, error) {
	if id == "" {
		return Session{}, ErrNotFound
	}
	body, err := s.client.Get(ctx, s.key(id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("get session from redis: %w", err)
	}
	plaintext, err := s.codec.Open(body, s.key(id))
	if err != nil {
		return Session{}, fmt.Errorf("decrypt redis session: %w", err)
	}
	var value Session
	if err := json.Unmarshal(plaintext, &value); err != nil {
		return Session{}, fmt.Errorf("decode redis session: %w", err)
	}
	return value, nil
}

func (s *RedisStore) Put(ctx context.Context, id string, value Session) error {
	if id == "" {
		return errors.New("session id is required")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode redis session: %w", err)
	}
	body, err = s.codec.Seal(body, s.key(id))
	if err != nil {
		return fmt.Errorf("encrypt redis session: %w", err)
	}
	created, err := s.client.SetNX(ctx, s.key(id), body, s.absoluteTTL).Result()
	if err != nil {
		return fmt.Errorf("create session in redis: %w", err)
	}
	if !created {
		return ErrAlreadyExists
	}
	return nil
}

func (s *RedisStore) Update(ctx context.Context, id, subject string, changes Changes) (Session, error) {
	return s.mutate(ctx, id, func(value Session) (Session, error) {
		if subject == "" || value.Subject != subject || !value.RevokedAt.IsZero() {
			return Session{}, ErrNotFound
		}
		return applyChanges(value, changes), nil
	})
}

func (s *RedisStore) UpdatePlatformRoles(ctx context.Context, id, subject string, roles []string, refreshedAt time.Time) (Session, error) {
	return s.mutate(ctx, id, func(value Session) (Session, error) {
		if subject == "" || value.Subject != subject || !value.RevokedAt.IsZero() {
			return Session{}, ErrNotFound
		}
		if !refreshedAt.Before(value.PlatformRolesRefreshedAt) {
			value.PlatformRoles = append([]string(nil), roles...)
			value.PlatformRolesRefreshedAt = refreshedAt
		}
		return value, nil
	})
}

func (s *RedisStore) Revoke(ctx context.Context, id string, at time.Time) error {
	_, err := s.mutate(ctx, id, func(value Session) (Session, error) {
		if value.RevokedAt.IsZero() {
			value.RevokedAt = at
		}
		return value, nil
	})
	return err
}

// All existing-session writes use the latest encrypted value, preserve its TTL,
// and conflict with concurrent revocation. XX also prevents recreating a key
// that expires while an update is in flight.
func (s *RedisStore) mutate(ctx context.Context, id string, change func(Session) (Session, error)) (Session, error) {
	if id == "" {
		return Session{}, ErrNotFound
	}
	key := s.key(id)
	var updated Session
	for range 8 {
		err := s.client.Watch(ctx, func(tx *redis.Tx) error {
			body, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return ErrNotFound
			}
			if err != nil {
				return fmt.Errorf("read session for update: %w", err)
			}
			plaintext, err := s.codec.Open(body, key)
			if err != nil {
				return fmt.Errorf("decrypt session for update: %w", err)
			}
			var value Session
			if err := json.Unmarshal(plaintext, &value); err != nil {
				return fmt.Errorf("decode session for update: %w", err)
			}
			value, err = change(value)
			if err != nil {
				return err
			}
			plaintext, err = json.Marshal(value)
			if err != nil {
				return fmt.Errorf("encode session update: %w", err)
			}
			body, err = s.codec.Seal(plaintext, key)
			if err != nil {
				return fmt.Errorf("encrypt session update: %w", err)
			}
			var written *redis.BoolCmd
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				written = pipe.SetXX(ctx, key, body, redis.KeepTTL)
				return nil
			})
			if err != nil {
				return err
			}
			if !written.Val() {
				return ErrNotFound
			}
			updated = value
			return nil
		}, key)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		if err != nil {
			return Session{}, err
		}
		return clone(updated), nil
	}
	return Session{}, errors.New("session update conflicted repeatedly")
}

func (s *RedisStore) Ping(ctx context.Context) error {
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("ping redis: %w", err)
	}
	return nil
}

func (s *RedisStore) Close() error {
	return s.client.Close()
}

func (s *RedisStore) key(id string) string {
	sum := sha256.Sum256([]byte(id))
	return s.keyPrefix + hex.EncodeToString(sum[:])
}
