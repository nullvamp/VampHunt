import { useEffect, useRef } from "react";
import {
  EditorView,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  drawSelection,
  tooltips,
} from "@codemirror/view";
import { EditorState, Prec } from "@codemirror/state";
import {
  defaultKeymap,
  history,
  historyKeymap,
  insertNewlineAndIndent,
  indentWithTab,
} from "@codemirror/commands";
import { StreamLanguage, syntaxHighlighting, HighlightStyle, bracketMatching } from "@codemirror/language";
import { powerShell } from "@codemirror/legacy-modes/mode/powershell";
import { python } from "@codemirror/legacy-modes/mode/python";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { sql, SQLite } from "@codemirror/lang-sql";
import {
  autocompletion,
  type CompletionSource,
  completionKeymap,
  acceptCompletion,
  startCompletion,
  completionStatus,
  completeFromList,
  closeBrackets,
  closeBracketsKeymap,
} from "@codemirror/autocomplete";
import { tags } from "@lezer/highlight";
import { languages, type Language } from "./labModel";
const palette = HighlightStyle.define([
  { tag: [tags.keyword, tags.operator, tags.controlKeyword, tags.modifier], color: "#c2a7fa" },
  { tag: [tags.name, tags.variableName], color: "#a3ccff" },
  {
    tag: [
      tags.function(tags.variableName),
      tags.standard(tags.variableName),
      tags.typeName,
      tags.definition(tags.variableName),
    ],
    color: "#c5b1ff",
  },
  { tag: [tags.string, tags.special(tags.string)], color: "#8addc7" },
  { tag: tags.comment, color: "#8895aa", fontStyle: "italic" },
  { tag: tags.number, color: "#ffca8d" },
  { tag: [tags.attributeName, tags.propertyName], color: "#91c4fc" },
]);
const shellWords =
  "cd ls pwd clear for do done if then fi vh events registry mft connections matches plist evtx hive jq awk sed find -name -iname -size -type -newermt grep -rniF cat sha256sum head wc rg sqlite3 file plistutil hivexml";
const suggestions = {
  powershell:
    "cd dir ls pwd cls Set-Location Get-Location Join-Path Test-Path -LiteralPath $env:SystemRoot function foreach if elseif else try catch ForEach-Object Get-VHFileHash Get-VHEvent Get-VHRegistry Get-VHMftRecord Get-VHConnection Get-VHRuleMatch ConvertTo-Json Get-ChildItem -Force -Path -Filter -File -Directory -Recurse Get-Content Get-FileHash -Algorithm SHA256 Select-String -SimpleMatch -Pattern -CaseSensitive Group-Object Measure-Object Where-Object -gt -lt Sort-Object -Descending Select-Object -First FullName Name DirectoryName Length CreationTime LastWriteTime LastAccessTime Count Extension Type Record Path Hash Algorithm LineNumber Line",
  python:
    "import vh vh.evidence vh.emit vh.events vh.registry vh.mft vh.connections vh.matches vh.file_hash vh.plist vh.evtx vh.hive def return for if elif else print range pathlib hashlib json re",
  bash: shellWords,
  zsh: shellWords + " print typeset setopt unsetopt zmodload emulate ZSH_VERSION",
};
function languageTools(language: Language, terminal: boolean, paths: CompletionSource) {
  if (language === "sql")
    return [
      sql({
        dialect: SQLite,
        schema: {
          events: [
            "id",
            "timestamp_utc",
            "artifact_type",
            "event_type",
            "host",
            "user",
            "process",
            "path",
            "summary",
            "source_table",
          ],
          entities: ["entity_type", "value", "event_count"],
          relationships: [
            "source_type",
            "source_value",
            "target_type",
            "target_value",
            "relation",
            "event_count",
          ],
        },
      }),
      autocompletion(),
    ];
  const list = completeFromList([
    ...(language === "python" ? [] : ["$Evidence"]),
    ...suggestions[language].split(" "),
    ...(language === "powershell" ? ["Read-VHEvtx", "Read-VHHive", "Read-VHPlist"] : []),
  ]);
  return [
    StreamLanguage.define(language === "powershell" ? powerShell : language === "python" ? python : shell),
    autocompletion({
      activateOnTyping: !terminal,
      tooltipClass: () => "sl-completions",
      override: [
        paths,
        (ctx) => {
          if (
            terminal &&
            /[\\/]/.test(
              ctx.state.sliceDoc(ctx.state.doc.lineAt(ctx.pos).from, ctx.pos).split(/\s+/).at(-1) ?? "",
            )
          )
            return null;
          const token = ctx.matchBefore(/[$.\w-]*/);
          if (!token || (!ctx.explicit && token.text.length < 2)) return null;
          const options = list(ctx);
          return options && { ...options, from: token.from, validFor: /^[$.\w-]*$/ };
        },
      ],
    }),
  ];
}

export function LabEditor(props: {
  language: Language;
  initial: string;
  onEdit: (value: string) => void;
  run: () => void;
  visible: boolean;
  console?: {
    paths: CompletionSource;
    history: (delta: number) => string | undefined;
    clear: () => void;
    interrupt: () => void;
    busy: boolean;
  };
}) {
  const node = useRef<HTMLDivElement>(null);
  const current = useRef(props);
  current.current = props;
  const editor = useRef<EditorView>();
  useEffect(() => {
    if (!node.current) return;
    const { initial, language } = current.current;
    const view = new EditorView({
      parent: node.current,
      state: EditorState.create({
        doc: initial,
        extensions: [
          ...languageTools(
            language,
            !!current.current.console,
            (ctx) => current.current.console?.paths(ctx) ?? null,
          ),
          history(),
          ...(current.current.console
            ? []
            : [lineNumbers(), highlightActiveLineGutter(), highlightActiveLine()]),
          drawSelection(),
          tooltips({ parent: document.body }),
          bracketMatching(),
          closeBrackets(),

          syntaxHighlighting(palette),
          EditorView.contentAttributes.of({
            "aria-label": languages[language] + (current.current.console ? " command" : " editor"),
            spellcheck: "false",
          }),
          EditorView.theme(
            {
              "&": { height: "100%", color: "#e0e5f1", backgroundColor: "#0d1016" },
              ".cm-content": { padding: "14px 0", caretColor: "#e5dbff" },
              ".cm-line": { padding: "0 16px" },
              ".cm-scroller": {
                fontFamily: "var(--vh-mono)",
                fontSize: "14px",
                lineHeight: "1.75",
                overflow: "auto",
              },
              ".cm-gutters": {
                backgroundColor: "#0d1016",
                color: "#758196",
                borderRight: "1px solid #222936",
                paddingRight: "9px",
                paddingLeft: "7px",
              },
              ".cm-activeLine": { backgroundColor: "rgba(145,166,230,.075)" },
              ".cm-activeLineGutter": { color: "#cebfff", backgroundColor: "#151924" },
              ".cm-cursor": { borderLeftColor: "#efeaff" },
              "&.cm-focused": { outline: "none" },
              ".cm-selectionBackground": { backgroundColor: "#403654 !important" },
              "&.cm-focused .cm-selectionBackground": { backgroundColor: "#5b4686 !important" },
              ".cm-tooltip": { backgroundColor: "#1b202b", border: "1px solid #363e50", borderRadius: "5px" },
              ".cm-tooltip-autocomplete > ul > li[aria-selected]": {
                backgroundColor: "#41345d",
                color: "#f4efff",
              },
            },
            { dark: true },
          ),
          ...(current.current.console
            ? [
                Prec.highest(
                  keymap.of([
                    { key: "Shift-Enter", run: insertNewlineAndIndent },
                    {
                      key: "Enter",
                      run: () => {
                        current.current.run();
                        return true;
                      },
                    },
                    {
                      key: "Ctrl-l",
                      run: () => {
                        current.current.console?.clear();
                        return true;
                      },
                    },
                    {
                      key: "Ctrl-c",
                      run: (view) => {
                        if (!view.state.selection.main.empty) return false;
                        current.current.console?.interrupt();
                        return true;
                      },
                    },
                    { key: "Tab", run: (view) => acceptCompletion(view) || startCompletion(view) },
                    ...["ArrowUp", "ArrowDown"].map((key, i) => ({
                      key,
                      run: (view: EditorView) => {
                        const sel = view.state.selection.main;
                        if (!sel.empty || view.state.doc.lines > 1 || completionStatus(view.state))
                          return false;
                        const value = current.current.console?.history(i ? 1 : -1);
                        if (value !== undefined)
                          view.dispatch({
                            changes: { from: 0, to: view.state.doc.length, insert: value },
                            selection: { anchor: value.length },
                          });
                        return true;
                      },
                    })),
                  ]),
                ),
              ]
            : []),
          keymap.of([
            {
              key: "Mod-Enter",
              run: () => {
                current.current.run();
                return true;
              },
            },
            ...completionKeymap,
            ...closeBracketsKeymap,
            ...defaultKeymap,
            ...historyKeymap,
            indentWithTab,
          ]),
          EditorView.updateListener.of((update) => {
            if (update.docChanged) current.current.onEdit(update.state.doc.toString());
          }),
        ],
      }),
    });
    editor.current = view;
    if (current.current.console && current.current.visible) view.focus();
    return () => {
      view.destroy();
      editor.current = undefined;
    };
  }, []);
  useEffect(() => {
    if (props.visible) editor.current?.requestMeasure();
  }, [props.visible]);
  useEffect(() => {
    if (props.console && !props.console.busy && props.visible) editor.current?.focus();
  }, [props.console?.busy, props.visible]);
  return <div className="sl-editor" ref={node} />;
}
