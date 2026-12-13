import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { i18nReady } from "./i18n";
import "./index.css";
import App from "./App";

// 等待初始语言包按需加载完成后再挂载 React 根节点，避免首屏闪现原始翻译 key。
void i18nReady.finally(() => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
});
