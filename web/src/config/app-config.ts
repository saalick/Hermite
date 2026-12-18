import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Hermite",
  version: packageJson.version,
  copyright: `© ${currentYear}, Hermite.`,
  meta: {
    title: t("Hermite — AI Pentesting for Your Domains"),
    description: t(
      "Sign up, verify your domain, and let Hermite's AI agents find vulnerabilities before attackers do.",
    ),
  },
};
