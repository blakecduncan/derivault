import { defineConfig } from "vitest/config";

// The experimental CI job installs only this package. Keep test discovery
// local so Vitest never tries to load the parent SDK's dependencies.
export default defineConfig({
  test: { environment: "node", include: ["test/**/*.test.ts"] },
});
