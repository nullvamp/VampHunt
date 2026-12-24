import { useEffect, useRef } from "react";
import {
  EditorView,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  drawSelection,
} from "@codemirror/view";
import { EditorState } from "@codemirror/state";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { StreamLanguage, syntaxHighlighting, HighlightStyle, bracketMatching } from "@codemirror/language";
import { powerShell } from "@codemirror/legacy-modes/mode/powershell";
import { python } from "@codemirror/legacy-modes/mode/python";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { sql, SQLite } from "@codemirror/lang-sql";
import {
  autocompletion,
  completionKeymap,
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
const shellWords = "for do done if then fi vh events registry mft connections matches plist evtx hive jq awk sed find -name -iname -size -type -newermt grep -rniF cat sha256sum head wc rg sqlite3 file plistutil hivexml";
const suggestions = {
  powershell:
    "function foreach if elseif else try catch ForEach-Object Get-VHFileHash Get-VHEvent Get-VHRegistry Get-VHMftRecord Get-VHConnection Get-VHRuleMatch ConvertTo-Json Get-ChildItem -Force -Path -Filter -File -Directory -Recurse Get-Content Get-FileHash -Algorithm SHA256 Select-String -SimpleMatch -Pattern -CaseSensitive Group-Object Measure-Object Where-Object -gt -lt Sort-Object -Descending Select-Object -First FullName Name DirectoryName Length CreationTime LastWriteTime LastAccessTime Count Extension Type Record Path Hash Algorithm LineNumber Line",
  python:
    "import vh vh.evidence vh.emit vh.events vh.registry vh.mft vh.connections vh.matches vh.file_hash vh.plist vh.evtx vh.hive def return for if elif else print range pathlib hashlib json re",
  bash: shellWords,
  zsh: shellWords + " print typeset setopt unsetopt zmodload emulate ZSH_VERSION",
};
function languageTools(language: Language) {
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
      override: [
        (ctx) => {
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
          ...languageTools(language),
          history(),
          lineNumbers(),
          drawSelection(),
          bracketMatching(),
          closeBrackets(),
          highlightActiveLineGutter(),
          highlightActiveLine(),
          syntaxHighlighting(palette),
          EditorView.contentAttributes.of({
            "aria-label": languages[language] + " editor",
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
              ".cm-activeLine,.cm-activeLineGutter": { backgroundColor: "#151924" },
              ".cm-activeLineGutter": { color: "#cebfff" },
              ".cm-cursor": { borderLeftColor: "#efeaff" },
              "&.cm-focused": { outline: "none" },
              "&.cm-focused .cm-selectionBackground,.cm-selectionBackground": { backgroundColor: "#413461" },
              ".cm-tooltip": { backgroundColor: "#1b202b", border: "1px solid #363e50", borderRadius: "5px" },
              ".cm-tooltip-autocomplete > ul > li[aria-selected]": {
                backgroundColor: "#41345d",
                color: "#f4efff",
              },
            },
            { dark: true },
          ),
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
    return () => {
      view.destroy();
      editor.current = undefined;
    };
  }, []);
  useEffect(() => {
    if (props.visible) editor.current?.requestMeasure();
  }, [props.visible]);
  return <div className="sl-editor" ref={node} />;
}
