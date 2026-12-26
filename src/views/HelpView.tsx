import { useApp } from "../app-context";
import { t } from "../i18n";

export function HelpView() {
  const { settings } = useApp();
  const strings = t(settings.language);
  return (
    <div>
      <h1 className="display">{strings.title}</h1>
      <p className="lede">{strings.lede}</p>
      <section className="panel">
        <h2 className="title">{strings.quickStart}</h2>
        <ol>
          {strings.quickStartItems.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ol>
      </section>
      <section className="panel">
        <h2 className="title">{strings.safety}</h2>
        <ul>
          {strings.safetyItems.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
      <section className="panel">
        <h2 className="title">{strings.data}</h2>
        <ul>
          {strings.dataItems.map((item) => (
            <li key={item}>
              <code>{item}</code>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
