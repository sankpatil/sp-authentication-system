const authConfig = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL,

  token: {
    accessTokenKey: "sp_auth_accessToken",
    refreshTokenKey: "sp_auth_refreshToken",
    tokenType: "Bearer",
  },

  roles: {
    USER: "USER",
    ADMIN: "ADMIN",
  },

  endpoints: {
    register: "/auth/register",
    login: "/auth/login",
    refresh: "/auth/refresh",
    logout: "/auth/logout",
    me: "/auth/me",
    verifyEmail: "/auth/verify-email",
    resendVerification: "/auth/resend-verification",
    forgotPassword: "/auth/forgot-password",
    resetPassword: "/auth/reset-password",
    oauth2Exchange: "/auth/oauth2/exchange",
    userProfile: "/users/me",
    updateProfile: "/users/me",
    changePassword: "/users/me/password",
  },
};

export default authConfig;
