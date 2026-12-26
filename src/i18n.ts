import de from "./locales/de.json";
import en from "./locales/en.json";
import es from "./locales/es.json";
import fr from "./locales/fr.json";

export interface HelpStrings {
  title: string;
  lede: string;
  quickStart: string;
  quickStartItems: string[];
  safety: string;
  safetyItems: string[];
  data: string;
  dataItems: string[];
}

const BUNDLES: Record<string, HelpStrings> = {
  "en-US": en as HelpStrings,
  "de-DE": de as HelpStrings,
  "es-ES": es as HelpStrings,
  "fr-FR": fr as HelpStrings,
};

export function t(locale: string): HelpStrings {
  return BUNDLES[locale] ?? BUNDLES["en-US"];
}
