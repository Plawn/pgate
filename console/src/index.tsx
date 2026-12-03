import { render } from "solid-js/web";
import "glass-ui-solid/styles.css";
import "./index.css";
import App from "./App";
import { initialize } from "./auth";

void initialize();
render(() => <App />, document.getElementById("root")!);
