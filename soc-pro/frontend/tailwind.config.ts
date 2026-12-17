import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        plane: "#0b0b0b",
        surface: "#191919",
        raised: "#232323",
        line: "#333333",
        ink: "#efefef",
        muted: "#9c9c9c",
        accent: "#338ced",
        critical: "#dc3c3d",
        serious: "#f18a59",
        warning: "#fbb315",
        good: "#0aac23",
      },
    },
  },
  plugins: [],
};

export default config;
