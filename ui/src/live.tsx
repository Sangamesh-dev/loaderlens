import { render } from "preact";
import "@fontsource/geist/400.css";
import "@fontsource/geist/600.css";
import "./styles.css";
import { LiveApp } from "./LiveApp";

const root = document.getElementById("app");
if (root) render(<LiveApp />, root);
