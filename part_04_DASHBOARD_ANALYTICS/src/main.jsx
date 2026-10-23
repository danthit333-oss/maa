import React from "react";
import ReactDOM from "react-dom/client";
import "./styles.css";
import App from "./App";
import { initializeAuth } from "./auth";

initializeAuth().then((auth) => {
  ReactDOM.createRoot(document.getElementById("root")).render(
    <React.StrictMode><App auth={auth} /></React.StrictMode>,
  );
}).catch((error) => {
  document.getElementById("root").textContent = `Không thể đăng nhập quản trị: ${error.message}`;
});
