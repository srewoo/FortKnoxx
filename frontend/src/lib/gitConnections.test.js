import { connectionForUrl, gitHost, isRepositoryUrl } from "./gitConnections";

const cloud = { provider: "gitlab", name: "cloud", is_connected: true };
const own = { provider: "gitlab", name: "own", is_connected: true, base_url: "https://git.acme.io/api/v4" };
const gone = { provider: "github", name: "gh", is_connected: false };
const all = [own, cloud, gone];

test.each([
  ["https://gitlab.com/group/sub/demo", cloud],
  ["https://www.gitlab.com/a/b", cloud],
  ["git@gitlab.com:a/b.git", cloud],
  ["https://git.acme.io/a/b", own],
  ["https://gitlab.com.evil.com/a/b", null],
  ["https://github.com/a/b", null],
  ["gitlab", null],
  ["", null],
])("should match the saved connection when the URL is %s", (url, expected) => {
  expect(connectionForUrl(all, url)).toBe(expected);
});

test.each([
  ["https://gitlab.com", false],
  ["https://gitlab.com/group", false],
  ["https://gitlab.com/group/", false],
  ["https://gitlab.com/group/demo", true],
  ["https://gitlab.com/group/demo/", true],
  ["git@gitlab.com:a/b.git", true],
  ["git@gitlab.com:a", false],
  ["", false],
])("should tell whether %s names a repository", (url, expected) => {
  expect(isRepositoryUrl(url)).toBe(expected);
});

test("should return null when there is no host", () => {
  expect(gitHost(undefined)).toBeNull();
});
