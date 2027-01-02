import axios from "axios";
import authConfig from "../auth/authConfig";

const axiosInstance = axios.create({
  baseURL: authConfig.apiBaseUrl,

  headers: {
    "Content-Type": "application/json",
  },
});

console.log("API Base URL:", authConfig.apiBaseUrl);
console.log("Login Endpoint:", authConfig.endpoints.login);

export default axiosInstance;
