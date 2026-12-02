/**
 * /available-services answers with `available_engines` as an OBJECT keyed by
 * engine name, each value the services stored for it:
 *
 *   { postgresql: [{ service_name, is_enable }], nginx: [] }
 *
 * The panel shows one row per engine, expands to that engine's services, and
 * each service toggles through /pause-service and /restart-service.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import Dashboard from "./Dashboard";
import api from "../api/api";
import { _resetCatalog } from "../MonitorCredentials/MonitorCredentialDrawer";
import catalogFixture from "../MonitorCredentials/__fixtures__/technologies.json";

/**
 * This suite mounts the whole dashboard — charts, tables and the services
 * panel — twenty-six times, and each mount is seconds of work. Under a full
 * parallel run the 5s default expires while the assertion itself is fine, so
 * the budget is set to match what the suite actually costs.
 */
jest.setTimeout(20000);

const mockAgents = [
  { id: 1, agent_name: "UpdatedWindowAgent", host_name: "WIN", main_ip: "10.0.0.1", os: "Windows", release: "10", status: "active", group_name: "default", machine_architecture: "x64" },
];

const availableEngines = {
  postgresql: [
    { service_name: "databasepg3", is_enable: true },
    { service_name: "databasepg4", is_enable: false },
  ],
  nginx: [],
};

// CRA runs jest with resetMocks:true, so implementations are set per test.
jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

beforeEach(() => {
  _resetCatalog();
  api.get.mockImplementation((url) => {
    if (url === "/monitor-credentials/technologies") {
      return Promise.resolve({ data: { status: "success", data: catalogFixture } });
    }
    if (String(url).includes("get-agents")) {
      return Promise.resolve({ data: { status: "success", data: { agents: mockAgents } } });
    }
    if (String(url).includes("available-services")) {
      return Promise.resolve({
        data: {
          status: "success",
          message: "Available services fetched successfully",
          data: { available_engines: availableEngines },
        },
      });
    }
    return Promise.resolve({ data: { status: "success", data: {} } });
  });
});

async function openServices() {
  render(
    <MemoryRouter>
      <Dashboard />
    </MemoryRouter>
  );
  await waitFor(() => expect(screen.getByText("UpdatedWindowAgent")).toBeInTheDocument());

  // The agents area now defaults to the widget-card view; these flows
  // exercise the table, so switch to it first.
  fireEvent.click(screen.getByTitle(/table view/i));

  fireEvent.click(screen.getByTitle(/show available services/i));
  await waitFor(() => expect(screen.getByText("postgresql")).toBeInTheDocument());
}

/** The engine row for `engine`. */
function engineRow(engine) {
  return screen.getByText(engine).closest("tr");
}

test("every engine gets a row, including one with no services", async () => {
  await openServices();

  expect(screen.getByText("postgresql")).toBeInTheDocument();
  expect(screen.getByText("nginx")).toBeInTheDocument();
});

test("the row says how many services the engine has", async () => {
  await openServices();

  expect(within(engineRow("postgresql")).getByText("2 services")).toBeInTheDocument();
  expect(within(engineRow("nginx")).getByText(/no services yet/i)).toBeInTheDocument();
});

test("an engine with no services offers nothing to expand", async () => {
  await openServices();

  expect(within(engineRow("nginx")).queryByTitle(/show nginx services/i)).not.toBeInTheDocument();
});

test("+ reveals that engine's services, and nothing else's", async () => {
  await openServices();

  expect(screen.queryByText("databasepg3")).not.toBeInTheDocument();

  fireEvent.click(screen.getByTitle(/show postgresql services/i));

  expect(screen.getByText("databasepg3")).toBeInTheDocument();
  expect(screen.getByText("databasepg4")).toBeInTheDocument();
});

test("each service shows its state as a toggle", async () => {
  await openServices();
  fireEvent.click(screen.getByTitle(/show postgresql services/i));
  expect(screen.getByTitle(/pause databasepg3/i)).toHaveTextContent("Enabled");
  expect(screen.getByTitle(/start databasepg4/i)).toHaveTextContent("Disabled");
});

test("turning an enabled service off calls /pause-service", async () => {
  await openServices();
  fireEvent.click(screen.getByTitle(/show postgresql services/i));

  fireEvent.click(screen.getByTitle(/pause databasepg3/i));

  await waitFor(() =>
    expect(api.get).toHaveBeenCalledWith("/pause-service", {
      params: { agent_name: "UpdatedWindowAgent", service_name: "databasepg3" },
    })
  );
  await waitFor(() => expect(screen.getByTitle(/start databasepg3/i)).toHaveTextContent("Disabled"));
});

test("turning a disabled service on calls /restart-service", async () => {
  await openServices();
  fireEvent.click(screen.getByTitle(/show postgresql services/i));

  fireEvent.click(screen.getByTitle(/start databasepg4/i));

  await waitFor(() =>
    expect(api.get).toHaveBeenCalledWith("/restart-service", {
      params: { agent_name: "UpdatedWindowAgent", service_name: "databasepg4" },
    })
  );
  await waitFor(() => expect(screen.getByTitle(/pause databasepg4/i)).toHaveTextContent("Enabled"));
});

test("a failed toggle is reported and leaves the row alone", async () => {
  await openServices();
  fireEvent.click(screen.getByTitle(/show postgresql services/i));

  api.get.mockRejectedValueOnce({ response: { status: 504, data: { detail: "Agent did not respond" } } });
  fireEvent.click(screen.getByTitle(/pause databasepg3/i));

  expect(await screen.findByRole("alert")).toHaveTextContent(/did not respond/i);
  expect(screen.getByTitle(/pause databasepg3/i)).toHaveTextContent("Enabled");
});

/**
 * v9.3: "+ Add credential" opens the per-technology drawer (MonitorCredentials/), preselected from the engine
 * row, with that technology's own form from GET /monitor-credentials/technologies.
 */
describe("adding a credential from an engine row", () => {
  async function openAddForm(engine) {
    await openServices();
    fireEvent.click(
      within(engineRow(engine)).getByRole("button", { name: /add credential/i })
    );
    await screen.findByText("Add monitor credential");
  }

  test("the row offers Add credential, not a view link", async () => {
    await openServices();

    expect(
      within(engineRow("postgresql")).getByRole("button", { name: /add credential/i })
    ).toBeInTheDocument();
    expect(screen.queryByText(/view credentials/i)).not.toBeInTheDocument();
  });

  test("the engine it was opened from picks the technology and its form", async () => {
    await openAddForm("postgresql");

    expect(await screen.findByRole("radio", { name: "PostgreSQL" })).toHaveAttribute("aria-checked", "true");
    expect(await screen.findByTestId("mc-form-postgresql")).toBeInTheDocument();
    expect(screen.getByLabelText(/^Database/, { selector: "input" })).toHaveValue("postgres");
    expect(screen.getByLabelText(/^sslmode/)).toHaveValue("prefer");
  });

  test("the port is the technology's default", async () => {
    await openAddForm("postgresql");

    expect(await screen.findByDisplayValue("5432")).toBeInTheDocument();
  });

  test("nginx gets the stub_status form rather than a database form", async () => {
    await openServices();
    fireEvent.click(
      within(engineRow("nginx")).getByRole("button", { name: /add credential/i })
    );

    expect(await screen.findByTestId("mc-form-nginx")).toBeInTheDocument();
    expect(screen.getByDisplayValue("http://127.0.0.1/nginx_status")).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Database/, { selector: "input" })).not.toBeInTheDocument();
  });

  test("saving without the required fields is refused", async () => {
    await openAddForm("postgresql");
    await screen.findByTestId("mc-form-postgresql");

    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/fill in: user/i);
    expect(api.post).not.toHaveBeenCalled();
  });

  test("with the form filled it posts /monitor-credentials", async () => {
    api.post.mockResolvedValue({ data: { status: "success", data: { credential: { name: "postgresql-127.0.0.1" }, monitor: { started: true } } } });
    await openAddForm("postgresql");
    await screen.findByTestId("mc-form-postgresql");

    fireEvent.change(screen.getByLabelText(/^User/), { target: { value: "mon" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith(
        "/monitor-credentials",
        expect.objectContaining({
          technology: "postgresql",
          engine: "postgresql",
          agent_name: "UpdatedWindowAgent",
          values: expect.objectContaining({ host: "127.0.0.1", port: 5432, user_name: "mon", dbname: "postgres" }),
        }),
        expect.anything()
      )
    );
  });
});

/**
 * Deleting a credential also tells the agent to stop that service, so the row
 * asks before it goes, and only disappears once the server has confirmed.
 */
describe("deleting a service", () => {
  async function openPostgres() {
    await openServices();
    fireEvent.click(screen.getByTitle(/show postgresql services/i));
  }

  test("the row offers Delete", async () => {
    await openPostgres();

    expect(screen.getByTitle(/delete databasepg3/i)).toBeInTheDocument();
  });

  test("one click asks rather than deletes", async () => {
    await openPostgres();

    fireEvent.click(screen.getByTitle(/delete databasepg3/i));

    expect(screen.getByText("Delete?")).toBeInTheDocument();
    expect(api.delete).not.toHaveBeenCalled();
  });

  test("No backs out and leaves the row alone", async () => {
    await openPostgres();

    fireEvent.click(screen.getByTitle(/delete databasepg3/i));
    fireEvent.click(screen.getByRole("button", { name: "No" }));

    expect(api.delete).not.toHaveBeenCalled();
    expect(screen.getByText("databasepg3")).toBeInTheDocument();
  });

  test("Yes calls DELETE /delete-credential with the agent and service", async () => {
    api.delete.mockResolvedValue({ data: { status: "success" } });
    await openPostgres();

    fireEvent.click(screen.getByTitle(/delete databasepg3/i));
    fireEvent.click(screen.getByRole("button", { name: "Yes" }));

    await waitFor(() =>
      expect(api.delete).toHaveBeenCalledWith("/delete-credential", {
        params: { agent_name: "UpdatedWindowAgent", service_name: "databasepg3" },
      })
    );
  });

  test("the row goes once the server confirms — and only that row", async () => {
    api.delete.mockResolvedValue({ data: { status: "success" } });
    await openPostgres();

    fireEvent.click(screen.getByTitle(/delete databasepg3/i));
    fireEvent.click(screen.getByRole("button", { name: "Yes" }));

    await waitFor(() => expect(screen.queryByText("databasepg3")).not.toBeInTheDocument());
    expect(screen.getByText("databasepg4")).toBeInTheDocument();
  });

  test("a failed delete keeps the row and says why", async () => {
    api.delete.mockRejectedValueOnce({
      response: { status: 404, data: { detail: "Credential not found" } },
    });
    await openPostgres();

    fireEvent.click(screen.getByTitle(/delete databasepg3/i));
    fireEvent.click(screen.getByRole("button", { name: "Yes" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/was not found/i);
    expect(screen.getByText("databasepg3")).toBeInTheDocument();
  });
});

/**
 * Saving closes the drawer; the services list is re-read and the panel says what happened (including
 * whether the monitor started on the agent).
 */
describe("after the credential is added", () => {
  async function addOne() {
    api.post.mockResolvedValue({ data: { status: "success", data: { credential: { name: "databasepg9" }, monitor: { started: true } } } });
    await openServices();
    fireEvent.click(
      within(engineRow("postgresql")).getByRole("button", { name: /add credential/i })
    );
    await screen.findByTestId("mc-form-postgresql");
    fireEvent.change(screen.getByLabelText(/^User/), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText(/^Monitor name/), { target: { value: "databasepg9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
  }

  test("the drawer closes", async () => {
    await addOne();

    await waitFor(() => expect(screen.queryByText("Add monitor credential")).not.toBeInTheDocument());
  });

  test("the services list is re-read, so the new service shows up", async () => {
    await addOne();

    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith("/available-services", {
        params: { agent_name: "UpdatedWindowAgent" },
      })
    );
  });

  test("the panel says what was added and that the monitor started", async () => {
    await addOne();

    expect(await screen.findByRole("status")).toHaveTextContent(
      /databasepg9 added - monitor started on the agent/i
    );
  });
});

describe("editing a stored credential", () => {
  test("Edit on a service row loads it, with the password left blank = keep", async () => {
    const getImpl = api.get.getMockImplementation();
    api.get.mockImplementation((url, cfg) => {
      if (url === "/monitor-credentials") {
        return Promise.resolve({ data: { data: { items: [{
          id: 7, name: "databasepg3", technology: "postgresql", engine: "postgresql", is_active: true,
          values: { host: "db.lan", port: 5433, dbname: "erp", user_name: "mon", sslmode: "require", name: "databasepg3" },
          secrets_set: { password: true }, last_test: null }] } } });
      }
      return getImpl(url, cfg);
    });
    await openServices();
    fireEvent.click(screen.getByTitle(/show postgresql services/i));
    fireEvent.click(screen.getByTitle(/edit or test databasepg3/i));

    expect(await screen.findByText("Edit databasepg3")).toBeInTheDocument();
    expect(await screen.findByDisplayValue("db.lan")).toBeInTheDocument();
    expect(screen.getByDisplayValue("5433")).toBeInTheDocument();
    expect(screen.getByLabelText(/^sslmode/)).toHaveValue("require");
    expect(screen.getByPlaceholderText("Stored - leave blank to keep")).toHaveValue("");
    expect(screen.getByRole("radio", { name: "PostgreSQL" })).toBeDisabled();
  });
});
