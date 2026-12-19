//go:build linux

package secrets

import (
	"errors"

	"github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

// systemKeyring is the Secret Service (GNOME Keyring, KWallet), with the same item attributes
// and label as the bash version's secret-tool calls:
//
//	secret-tool store --label="isardvdi-cli NAME" service isardvdi-cli item NAME
//
// so both versions find each other's API key and token. (go-keyring's own Set/Get use
// "username" instead of "item", which bash's items don't have.)
type systemKeyring struct{}

const (
	ssService = "org.freedesktop.secrets"
	ssPath    = "/org/freedesktop/secrets"
	ssIface   = "org.freedesktop.Secret.Service"
	// The default collection, where secret-tool stores (usually "login").
	ssDefault = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
)

func attrs(service, name string) map[string]string {
	return map[string]string{"service": service, "item": name}
}

// find returns the matching items of every collection, unlocking the locked ones (the keyring
// may ask for its password: the store's 60 s timeout covers that).
func find(svc *ss.SecretService, service, name string) ([]dbus.ObjectPath, error) {
	var unlocked, locked []dbus.ObjectPath
	obj := svc.Object(ssService, ssPath)
	if err := obj.Call(ssIface+".SearchItems", 0, attrs(service, name)).Store(&unlocked, &locked); err != nil {
		return nil, err
	}
	for _, it := range locked {
		if err := svc.Unlock(it); err != nil {
			return nil, err
		}
		unlocked = append(unlocked, it)
	}
	return unlocked, nil
}

func (systemKeyring) Set(service, name, secret string) error {
	svc, err := ss.NewSecretService()
	if err != nil {
		return err
	}
	session, err := svc.OpenSession()
	if err != nil {
		return err
	}
	defer svc.Close(session)
	col := svc.Object(ssService, ssDefault)
	if err := svc.Unlock(ssDefault); err != nil {
		return err
	}
	// CreateItem with replace=true replaces the item with the same attributes.
	return svc.CreateItem(col, "isardvdi-cli "+name, attrs(service, name), ss.NewSecret(session.Path(), secret))
}

func (systemKeyring) Get(service, name string) (string, error) {
	svc, err := ss.NewSecretService()
	if err != nil {
		return "", err
	}
	items, err := find(svc, service, name)
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return "", ErrNotFound
	}
	session, err := svc.OpenSession()
	if err != nil {
		return "", err
	}
	defer svc.Close(session)
	s, err := svc.GetSecret(items[0], session.Path())
	if err != nil {
		return "", err
	}
	return string(s.Value), nil
}

// Delete removes every matching item (as secret-tool clear does).
func (systemKeyring) Delete(service, name string) error {
	svc, err := ss.NewSecretService()
	if err != nil {
		return err
	}
	items, err := find(svc, service, name)
	if err != nil {
		return err
	}
	var errs []error
	for _, it := range items {
		errs = append(errs, svc.Delete(it))
	}
	return errors.Join(errs...)
}
