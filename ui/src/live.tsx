import { render } from "preact";
import "@fontsource/geist/latin-400.css";
import "@fontsource/geist/latin-600.css";
import "@fontsource/geist-mono/latin-400.css";
import "@fontsource/geist-mono/latin-600.css";
import "./styles.css";
import { LiveApp } from "./LiveApp";

const root = document.getElementById("app");
if (root) render(<LiveApp />, root);
