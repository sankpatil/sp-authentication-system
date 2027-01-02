
import authConfig from "./authConfig";

const tokenManager = {
  // Save access token
  setAccessToken: (token) => {
    localStorage.setItem(
      authConfig.token.accessTokenKey,
      token
    );
  },

  // Get access token
  getAccessToken: () => {
    return localStorage.getItem(
      authConfig.token.accessTokenKey
    );
  },

  // Save refresh token
  setRefreshToken: (token) => {
    localStorage.setItem(
      authConfig.token.refreshTokenKey,
      token
    );
  },

  // Get refresh token
  getRefreshToken: () => {
    return localStorage.getItem(
      authConfig.token.refreshTokenKey
    );
  },

  // Clear both tokens
  clearTokens: () => {
    localStorage.removeItem(
      authConfig.token.accessTokenKey
    );

    localStorage.removeItem(
      authConfig.token.refreshTokenKey
    );
  },
};

export default tokenManager;
