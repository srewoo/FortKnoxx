import axios from "axios";
import { flush, mount } from "@/testing/mount";
import DefectDojoCard, { dojoRequest } from "./DefectDojoCard";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: {} }), put: () => Promise.resolve({ data: {} }), delete: () => Promise.resolve({ data: {} }) } }));

const SAVED = { configured: true, base_url: "https://dojo.example.com", engagement_id: 7 };
const EDIT = { permissions: ["secrets:update"] };

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

describe("DefectDojoCard", () => {
  it("should show a skeleton while it loads", async () => {
    axios.get = () => new Promise(() => {});
    view = await mount(<DefectDojoCard />, EDIT);
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should say that a failed load does not mean nothing is set up", async () => {
    axios.get = () => Promise.reject({ response: { data: { detail: "Not allowed" } } });
    view = await mount(<DefectDojoCard />, EDIT);
    await flush();
    expect(view.text()).toContain("This does not mean that none is set up.");
    expect(view.byTestId("dojo-state")).toBeNull();
  });

  it("should say so when nothing is connected", async () => {
    axios.get = () => Promise.resolve({ data: { configured: false } });
    view = await mount(<DefectDojoCard />, EDIT);
    await flush();
    expect(view.byTestId("dojo-state").textContent).toBe("Not connected.");
    expect(view.button("Remove connection")).toBeUndefined();
  });

  it("should never prefill the token and should ask for it on every save", async () => {
    const sent = [];
    axios.get = () => Promise.resolve({ data: SAVED });
    axios.put = (url, body) => {
      sent.push(body);
      return Promise.resolve({ data: SAVED });
    };
    view = await mount(<DefectDojoCard />, EDIT);
    await flush();
    expect(view.byTestId("dojo-state").textContent).toContain("https://dojo.example.com");
    expect(view.byTestId("dojo-token").value).toBe("");
    expect(view.button("Save").disabled).toBe(true);
    await view.type(view.byTestId("dojo-token"), "dojo-token-123456");
    await view.click("Save");
    expect(sent).toEqual([{ base_url: "https://dojo.example.com", api_token: "dojo-token-123456", engagement_id: 7 }]);
    expect(view.byTestId("dojo-token").value).toBe("");
  });

  it("should show the server's refusal under the form", async () => {
    axios.get = () => Promise.resolve({ data: SAVED });
    axios.put = () => Promise.reject({ response: { data: { detail: "The address is not allowed." } } });
    view = await mount(<DefectDojoCard />, EDIT);
    await flush();
    await view.type(view.byTestId("dojo-token"), "dojo-token-123456");
    await view.click("Save");
    expect(view.byTestId("dojo-error").textContent).toBe("The address is not allowed.");
  });

  it("should not offer the form to a role that cannot change secrets", async () => {
    axios.get = () => Promise.resolve({ data: SAVED });
    view = await mount(<DefectDojoCard />);
    await flush();
    expect(view.byTestId("dojo-token")).toBeNull();
    expect(view.text()).toContain("can see this connection but not change it");
  });

  it("should send the engagement as a number and trim what was typed", () => {
    expect(dojoRequest({ baseUrl: " https://d.io ", engagement: "12", token: " tok-12345678 " })).toEqual({ base_url: "https://d.io", api_token: "tok-12345678", engagement_id: 12 });
  });
});
