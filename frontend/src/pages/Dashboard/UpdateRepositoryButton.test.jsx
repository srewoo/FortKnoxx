import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { AuthContext } from "@/lib/auth";
import UpdateRepositoryButton from "./UpdateRepositoryButton";
import useRepositoryUpdate from "./useRepositoryUpdate";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: () => Promise.resolve({ data: global.mockRepos }),
    post: (url) => global.mockPost(url),
  },
}));

global.IS_REACT_ACT_ENVIRONMENT = true;

const REPO = { id: "r1", name: "demo", scan_status: "completed" };

function Harness({ start }) {
  const [repos, setRepos] = useState([start]);
  const update = useRepositoryUpdate(repos, setRepos);
  return <UpdateRepositoryButton repo={repos[0]} updateRepository={update} />;
}

describe("UpdateRepositoryButton", () => {
  let container;
  let root;
  let posted;
  const button = () => container.querySelector("button");
  const open = async (permissions, start = REPO) => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () =>
      root.render(
        <AuthContext.Provider value={{ permissions }}>
          <Harness start={start} />
        </AuthContext.Provider>
      )
    );
  };

  beforeEach(() => {
    posted = [];
    global.mockPost = (url) => { posted.push(url); return Promise.resolve({ data: {} }); };
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should start a scan and stay disabled while it runs", async () => {
    global.mockRepos = [{ ...REPO, scan_status: "scanning" }];
    await open(["scan:start"]);
    await act(async () => button().click());
    expect(posted).toHaveLength(1);
    expect(posted[0]).toMatch(/\/scans\/r1$/);
    expect(button().disabled).toBe(true);
  });

  it("should be usable again when the update fails", async () => {
    global.mockRepos = [{ ...REPO, scan_status: "failed" }];
    global.mockPost = () => Promise.reject(new Error("no access"));
    await open(["scan:start"]);
    await act(async () => button().click());
    expect(button().disabled).toBe(false);
  });

  it("should be hidden from people who may not start scans", async () => {
    await open(["repo:view"]);
    expect(button()).toBeNull();
  });
});
