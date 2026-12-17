declare global {
  namespace Cloudflare {
    interface Env {
      PEPPER_EXAMPLE_APP_V1?: string;
      PEPPER_ANOTHER_APP_V1?: string;
    }

    interface GlobalProps {
      mainModule: typeof import("../src/index");
    }
  }
}

export {};
