export const styles = `
.fw {
  --line: color-mix(in srgb, currentColor 15%, transparent);
  --wash: color-mix(in srgb, currentColor 5%, transparent);
  --accent: light-dark(#056457, #6fe3c0);
  --danger: light-dark(#a62529, #ffa49b);
  color-scheme: light dark;
  font:
    14px/1.55 system-ui,
    sans-serif;
  height: 100vh;
  overflow: auto;
  padding: clamp(12px, 3vw, 32px);
  container-type: inline-size;
}
.fw * {
  box-sizing: border-box;
}
.fw fieldset {
  border: 0;
  min-width: 0;
  padding: 0;
  margin: 0;
}
.fw header,
.fw .row,
.fw .brand,
.fw nav,
.fw button:not([role="switch"]),
.fw .buttons {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.fw header,
.fw .heading,
.fw .rule {
  justify-content: space-between;
}
.fw header {
  border-bottom: 1px solid var(--line);
  padding-bottom: 18px;
  margin-bottom: 20px;
}
.fw .brand {
  gap: 12px;
}
.fw .brand > svg {
  color: var(--accent);
  width: 36px;
  height: 36px;
}
.fw h2,
.fw h3,
.fw h4 {
  margin: 0;
  font-weight: 620;
}
.fw h2 {
  font-size: 20px;
  letter-spacing: -0.03em;
  overflow-wrap: anywhere;
}
.fw h4,
.fw .rule b,
.fw .family,
.fw .pill {
  font-size: 11px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.fw small,
.fw p,
.fw h4,
.fw .fields label {
  opacity: 0.73;
  font-size: 13px;
}
.fw p {
  margin: 10px 0;
}
.fw svg {
  height: 15px;
  width: 15px;
  flex: none;
  display: inline-block;
  vertical-align: middle;
}
.fw button:not([role="switch"]),
.fw input:not([type="checkbox"]),
.fw select,
.fw textarea {
  font: inherit;
  font-size: 13px;
  background: transparent;
  color: inherit;
  border: 1px solid var(--line);
  border-radius: 7px;
  padding: 7px 11px;
  min-width: 0;
  max-width: 100%;
}
.fw button:not([role="switch"]) {
  cursor: pointer;
  font-weight: 520;
  justify-content: center;
}
.fw button:not([role="switch"]):hover:enabled,
.fw .chosen,
.fw .active {
  background: var(--wash);
  color: var(--accent);
  border-color: var(--accent);
}
.fw button:not([role="switch"]):disabled {
  opacity: 0.45;
  cursor: default;
}
.fw .primary {
  background: #08755f;
  color: white;
  border-color: transparent;
}
.fw .primary:hover:enabled {
  background: #095c4d;
  color: white;
}
.fw option {
  background: Canvas;
  color: CanvasText;
}
.fw .layout {
  display: grid;
  grid-template-columns: 205px minmax(0, 1fr);
  gap: 26px;
}
.fw aside {
  border-right: 1px solid var(--line);
  padding-right: 14px;
}
.fw aside button {
  width: 100%;
  justify-content: flex-start;
  flex-wrap: nowrap;
  overflow-wrap: anywhere;
  text-align: left;
  margin-top: 6px;
  border-color: transparent;
  padding: 9px 6px;
}
.fw aside svg {
  margin-left: auto;
}
.fw .family,
.fw .pill {
  font-size: 10px;
  border-radius: 5px;
  padding: 3px 6px;
  background: var(--wash);
}
.fw .new {
  margin-top: 18px;
  border-top: 1px solid var(--line);
  padding-top: 16px;
}
.fw .new button {
  justify-content: center;
  border-color: var(--line);
}
.fw .new svg {
  margin: 0;
}
.fw .pill {
  color: var(--accent);
  font-weight: bold;
}
.fw nav {
  margin: 17px 0 12px;
  border-bottom: 1px solid var(--line);
  gap: 4px;
}
.fw nav button {
  border: 0;
  border-radius: 0;
  border-bottom: 2px solid transparent;
  padding: 10px 12px;
}
.fw nav .active {
  border-bottom-color: var(--accent);
}
.fw .tools {
  margin: 16px 0;
}
.fw .tools input {
  flex: 1;
}
.fw .rule {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 13px 2px;
  border-bottom: 1px solid var(--line);
}
.fw .rule b {
  margin-left: 7px;
}
.fw code,
.fw pre,
.fw textarea {
  font:
    13px/1.65 ui-monospace,
    monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  display: block;
}
.fw code {
  margin-top: 3px;
}
.fw .buttons {
  gap: 3px;
  flex: none;
}
.fw .buttons button {
  border-color: transparent;
  padding: 6px;
}
.fw .buttons button:last-child:hover {
  color: var(--danger);
}
.fw .accept,
.fw .success {
  color: var(--accent);
}
.fw .drop,
.fw .reject,
.fw .warning {
  color: var(--danger);
}
.fw textarea {
  width: 100%;
  min-height: 42vh;
  tab-size: 2;
  resize: vertical;
}
.fw .fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin: 14px 0;
}
.fw .fields input,
.fw .fields select {
  display: block;
  width: 100%;
}
.fw .builder,
.fw .review,
.fw .notice,
.fw .progress,
.fw pre,
.fw .success {
  background: var(--wash);
  padding: 15px;
  border-radius: 10px;
  margin: 12px 0;
}
.fw .notice,
.fw .edited {
  background: #d69e191c;
  border: 1px solid #cc952f99;
}
.fw .builder .row span {
  flex: 1;
  font-size: 12px;
}
.fw .review pre {
  max-height: 36vh;
  overflow: auto;
}
.fw .progress,
.fw .warning,
.fw .success {
  position: sticky;
  top: 0;
  background: Canvas;
  z-index: 2;
  border: 1px solid var(--line);
}
@container (max-width:760px) {
  .fw .layout {
    grid-template-columns: minmax(0, 1fr);
    gap: 18px;
  }
  .fw aside {
    display: flex;
    flex-wrap: wrap;
    border: 0;
    gap: 6px;
  }
  .fw aside h4 {
    width: 100%;
  }
  .fw aside button {
    width: auto;
    margin: 0;
    border-color: var(--line);
  }
  .fw .new {
    display: flex;
    width: 100%;
    gap: 8px;
    margin-top: 6px;
  }
  .fw .new small {
    display: none;
  }
  .fw .rule {
    flex-wrap: wrap;
  }
  .fw nav button {
    padding: 8px;
  }
  .fw .buttons {
    gap: 8px;
  }
}
`;
