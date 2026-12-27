import Resources from "./pages/Resources";
import { Route, Router } from "@solidjs/router";
import Layout from "./components/Layout";
import Audit from "./pages/Audit";
import AuthCallback from "./pages/AuthCallback";
import Devices from "./pages/Devices";
import Locks from "./pages/Locks";
import Requests from "./pages/Requests";
import Sessions from "./pages/Sessions";
import { BASE, ROUTES } from "./routes";

export default function App() {
  return (
    <Router base={BASE} root={Layout}>
      <Route path={ROUTES.sessions} component={Sessions} />
      <Route path={ROUTES.resources} component={Resources} />
      <Route path={ROUTES.devices} component={Devices} />
      <Route path={ROUTES.locks} component={Locks} />
      <Route path={ROUTES.requests} component={Requests} />
      <Route path={ROUTES.audit} component={Audit} />
      <Route path={ROUTES.authCallback} component={AuthCallback} />
      <Route path="*" component={Sessions} />
    </Router>
  );
}
