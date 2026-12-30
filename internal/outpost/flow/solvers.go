package flow

import (
	"errors"
	"strconv"

	api "goauthentik.io/packages/client-go"
)

func (fe *FlowExecutor) solveChallenge_Identification(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewIdentificationChallengeResponseRequest()
	r.SetUidField(fe.getAnswer(StageIdentification))
	r.SetPassword(fe.getAnswer(StagePassword))
	return api.IdentificationChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_Password(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewPasswordChallengeResponseRequest(fe.getAnswer(StagePassword))
	return api.PasswordChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_UserLogin(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewUserLoginChallengeResponseRequest(true)
	return api.UserLoginChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_AuthenticatorValidate(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	// We only support duo and code-based authenticators, check if that's allowed
	var duoChallenge, codeChallenge *api.DeviceChallenge
	for _, devCh := range challenge.AuthenticatorValidationChallenge.DeviceChallenges {
		switch devCh.DeviceClass {
		case api.DEVICECLASSESENUM_DUO:
			duoChallenge = &devCh
		case api.DEVICECLASSESENUM_STATIC, api.DEVICECLASSESENUM_TOTP:
			if codeChallenge == nil {
				codeChallenge = &devCh
			}
		}
	}
	inner := api.NewAuthenticatorValidationChallengeResponseRequest()
	code := fe.getAnswer(StageAuthenticatorValidate)
	// With code-based MFA disabled the answer is the plain password, so it only takes
	// priority over a Duo push when the user explicitly entered a code
	if codeChallenge != nil && code != "" && (fe.mfaCodeEntered || duoChallenge == nil) {
		inner.SelectedChallenge = (*api.DeviceChallengeRequest)(codeChallenge)
		inner.Code = &code
	} else if duoChallenge != nil {
		devId, err := strconv.ParseInt(duoChallenge.DeviceUid, 10, 32)
		if err != nil {
			return api.FlowChallengeResponseRequest{}, errors.New("failed to convert duo device id to int")
		}
		devId32 := int32(devId)
		inner.SelectedChallenge = (*api.DeviceChallengeRequest)(duoChallenge)
		inner.Duo = &devId32
	} else {
		return api.FlowChallengeResponseRequest{}, errors.New("no compatible authenticator class found")
	}
	return api.AuthenticatorValidationChallengeResponseRequestAsFlowChallengeResponseRequest(inner), nil
}
