import { render } from "preact";
import "@fontsource/geist/latin-400.css";
import "@fontsource/geist/latin-600.css";
import "@fontsource/geist-mono/latin-400.css";
import "@fontsource/geist-mono/latin-600.css";
import "./styles.css";
import { App } from "./app";
import { loadData } from "./data";

const root = document.getElementById("app");
if (root) render(<App initial={loadData()} />, root);
