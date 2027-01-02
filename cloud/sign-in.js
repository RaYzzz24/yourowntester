import { CognitoIdentityProviderClient, InitiateAuthCommand, RespondToAuthChallengeCommand } from '@aws-sdk/client-cognito-identity-provider';
import { CognitoJwtVerifier } from 'aws-jwt-verify';

export class SignInError extends Error {}
const TEXT = {
  NotAuthorizedException: 'The email or password is not right, or the first password has expired.',
  UserNotFoundException: 'The email or password is not right, or the first password has expired.',
  InvalidParameterException: 'The email or password is not right, or the first password has expired.',
  CodeMismatchException: 'That took too long. Sign in again.',
  InvalidPasswordException: 'Choose a password with at least 12 characters, with capital and small letters and a number.',
  TooManyRequestsException: 'Too many tries. Wait a few minutes.',
  LimitExceededException: 'Too many tries. Wait a few minutes.',
};

/** Signing in with Cognito. The password goes to Cognito and is not kept or logged. */
export function cognito({ poolId, clientId, client = new CognitoIdentityProviderClient({}), verifier = CognitoJwtVerifier.create({ userPoolId: poolId, tokenUse: 'access', clientId }) }) {
  const ask = async (command) => {
    try {
      const r = await client.send(command);
      if (r.AuthenticationResult) return { token: r.AuthenticationResult.AccessToken, seconds: r.AuthenticationResult.ExpiresIn };
      if (r.ChallengeName === 'NEW_PASSWORD_REQUIRED') return { session: r.Session };
      throw new SignInError('This account needs a sign-in step that Checkup does not support.');
    } catch (e) {
      if (TEXT[e.name]) throw new SignInError(TEXT[e.name]);
      throw e;
    }
  };
  return {
    signIn: (email, password) => ask(new InitiateAuthCommand({ ClientId: clientId, AuthFlow: 'USER_PASSWORD_AUTH', AuthParameters: { USERNAME: email, PASSWORD: password } })),
    choosePassword: (email, password, session) => ask(new RespondToAuthChallengeCommand({ ClientId: clientId, ChallengeName: 'NEW_PASSWORD_REQUIRED', Session: session, ChallengeResponses: { USERNAME: email, NEW_PASSWORD: password } })),
    /** Checks the signature, the end date, and that the token was made for this app and not for someone else's. */
    isSignedIn: (token) => verifier.verify(token).then(() => true, () => false),
  };
}
