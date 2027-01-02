
import axiosInstance from "../services/axiosInstance";
import authConfig from "./authConfig";

const authService = {
  // Register new user
  register: async (registerData) => {
    const response = await axiosInstance.post(
      authConfig.endpoints.register,
      registerData
    );

    return response.data;
  },

  // Login user
  login: async (loginData) => {
    const response = await axiosInstance.post(
      authConfig.endpoints.login,
      loginData
    );

    return response.data;
  },

  // Generate new access and refresh tokens
  refreshToken: async (refreshToken) => {
    const response = await axiosInstance.post(
      authConfig.endpoints.refresh,
      { refreshToken }
    );

    return response.data;
  },

  // Logout user
  logout: async (refreshToken) => {
    const response = await axiosInstance.post(
      authConfig.endpoints.logout,
      { refreshToken }
    );

    return response.data;
  },

  // Get currently authenticated user
  getCurrentUser: async () => {
    const response = await axiosInstance.get(
      authConfig.endpoints.me
    );

    return response.data;
  },
};

export default authService;
