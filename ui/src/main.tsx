import { render } from "preact";
import "@fontsource/geist/400.css";
import "@fontsource/geist/600.css";
import "./styles.css";
import { App } from "./app";
import { loadData } from "./data";

const root = document.getElementById("app");
if (root) render(<App initial={loadData()} />, root);
