//go:build nofirebase

package server

import (
	"net/http"

	"heckel.io/ntfy/v2/model"
	"heckel.io/ntfy/v2/user"
)

// firebaseDeviceDelivery is a no-op stub in builds without Firebase support. The Server field,
// the HTTP routes and the dispatch hook exist in build-tag-free code, so the type and the
// Server methods below must exist in this build as well.
type firebaseDeviceDelivery struct{}

// newFirebaseDeviceDeliveryFromConfig always returns nil without Firebase; the device API is
// therefore disabled and its routes answer 404 via ensureFirebaseDevicesEnabled.
func newFirebaseDeviceDeliveryFromConfig(_ *Config, _ *firebaseClient, _ user.Auther) *firebaseDeviceDelivery {
	return nil
}

func (s *Server) handleFirebaseDeviceRegister(_ http.ResponseWriter, _ *http.Request, _ *visitor) error {
	return errFirebaseNotAvailable
}

func (s *Server) handleFirebaseDeviceDelete(_ http.ResponseWriter, _ *http.Request, _ *visitor) error {
	return errFirebaseNotAvailable
}

func (s *Server) publishToFirebaseDevices(_ *visitor, _ *model.Message) {
	// Nothing to do without Firebase
}
