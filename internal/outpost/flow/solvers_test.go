package flow

import (
	"context"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	api "goauthentik.io/packages/client-go"
)

func TestSolveChallenge_AuthenticatorValidate(t *testing.T) {
	duo := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_DUO, DeviceUid: "12"}
	totp := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_TOTP, DeviceUid: "34"}
	static := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_STATIC, DeviceUid: "56"}
	webauthn := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_WEBAUTHN, DeviceUid: "78"}

	for _, tc := range []struct {
		name         string
		password     string
		mfaCodeBased bool
		devices      []api.DeviceChallenge
		// Expected device class, empty if no device can be used
		class api.DeviceClassesEnum
		code  string
	}{
		{"code entered, duo first", "pass;123456", true, []api.DeviceChallenge{duo, totp}, api.DEVICECLASSESENUM_TOTP, "123456"},
		{"code entered, duo last", "pass;123456", true, []api.DeviceChallenge{totp, duo}, api.DEVICECLASSESENUM_TOTP, "123456"},
		{"static code entered", "pass;abcdef", true, []api.DeviceChallenge{duo, static}, api.DEVICECLASSESENUM_STATIC, "abcdef"},
		{"code entered, only duo", "pass;123456", true, []api.DeviceChallenge{duo}, api.DEVICECLASSESENUM_DUO, ""},
		{"no code entered", "pass", true, []api.DeviceChallenge{totp, duo}, api.DEVICECLASSESENUM_DUO, ""},
		{"no code entered, only totp", "pass", true, []api.DeviceChallenge{totp}, "", ""},
		{"code-based disabled, duo first", "pass", false, []api.DeviceChallenge{duo, totp}, api.DEVICECLASSESENUM_DUO, ""},
		{"code-based disabled, duo last", "pass", false, []api.DeviceChallenge{totp, duo}, api.DEVICECLASSESENUM_DUO, ""},
		{"code-based disabled, only totp", "123456", false, []api.DeviceChallenge{totp}, api.DEVICECLASSESENUM_TOTP, "123456"},
		{"unsupported device", "pass;123456", true, []api.DeviceChallenge{webauthn}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fe := NewFlowExecutor(context.TODO(), "", api.NewConfiguration(), logrus.Fields{})
			fe.SetSecrets(tc.password, tc.mfaCodeBased)
			res, err := fe.solveChallenge_AuthenticatorValidate(&api.ChallengeTypes{
				AuthenticatorValidationChallenge: &api.AuthenticatorValidationChallenge{DeviceChallenges: tc.devices},
			}, api.ApiFlowsExecutorSolveRequest{})
			if tc.class == "" {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			inner := res.AuthenticatorValidationChallengeResponseRequest
			assert.Equal(t, tc.class, inner.SelectedChallenge.DeviceClass)
			// Only the answer for the selected device may be sent, as authentik validates every answer it gets
			assert.Equal(t, tc.code, inner.GetCode())
			assert.Equal(t, tc.class == api.DEVICECLASSESENUM_DUO, inner.HasDuo())
		})
	}
}
