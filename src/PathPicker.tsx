import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import {
  ArrowRight,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Download,
  File,
  FileText,
  Folder,
  FolderOpen,
  HardDrive,
  Home,
  Monitor,
  PanelsTopLeft,
  Search,
  X,
} from "lucide-react";
import "./PathPicker.css";

type Options = { title: string; initial?: string; extensions?: string[] };
type Location = { label: string; path: string; drive: boolean };
type Item = { name: string; folder: boolean };
type Listing = {
  path: string;
  parent: string | null;
  items: Item[];
  more: boolean;
  skipped: number;
  chosen: boolean;
};
type Action = "initial" | "browse" | "choose";

const placeIcons = { Home, Desktop: Monitor, Documents: FileText, Downloads: Download };

function child(folder: string, name: string) {
  const separator = folder.startsWith("/") ? "/" : "\\";
  return folder.replace(/[\\/]+$/, "") + separator + name;
}

let picking = false;

export function pickPath(options: Options): Promise<string | null> {
  if (picking) return Promise.resolve(null);
  picking = true;
  return new Promise<string | null>((resolve) => {
    const host = document.createElement("div");
    document.body.appendChild(host);
    const root = createRoot(host);
    const finish = (value: string | null) => {
      root.unmount();
      host.remove();
      resolve(value);
    };
    root.render(<PathPicker {...options} finish={finish} />);
  }).finally(() => {
    picking = false;
  });
}

function PathPicker({
  title,
  initial = "",
  extensions = [],
  finish,
}: Options & {
  finish: (value: string | null) => void;
}) {
  const modal = useRef<HTMLDialogElement>(null);
  const address = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const generation = useRef(0);
  const timer = useRef<number>();
  const [places, setPlaces] = useState<Location[]>([]);
  const [path, setPath] = useState(initial);
  const [listing, setListing] = useState<Listing>();
  const [pages, setPages] = useState<Item[]>([]);
  const [selected, setSelected] = useState<Item>();
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [nativeOpen, setNativeOpen] = useState(false);
  const [nativeFailed, setNativeFailed] = useState(false);
  const [history, setHistory] = useState<string[]>([]);
  const folders = !extensions.length;
  const changed = path.trim() !== listing?.path;
  const target = selected && listing ? child(listing.path, selected.name) : path.trim();

  function close(value: string | null) {
    generation.current++;
    modal.current?.close();
    finish(value);
  }

  // A slow response from a disconnected drive must never override another
  // location, close a newer picker or commit a selection after Cancel.
  function stopWaiting() {
    window.clearTimeout(timer.current);
    generation.current++;
    setBusy(false);
  }

  async function openWindowsDialog() {
    if (nativeOpen) return;
    setNativeOpen(true);
    setNativeFailed(false);
    const isCurrent = () => modal.current?.open;
    try {
      const value = await invoke<string | null>("pick_native", {
        options: { title, extensions, initial: listing?.path ?? path },
      });
      if (value && isCurrent()) {
        load(value, "choose");
      }
    } catch {
      if (isCurrent()) setNativeFailed(true);
    } finally {
      setNativeOpen(false);
    }
  }

  function load(
    location: string,
    action: Action = "browse",
    filter = "",
    cursors: Item[] = [],
    back = false,
  ) {
    stopWaiting();
    const id = generation.current;
    setBusy(true);
    setError("");
    setNativeFailed(false);
    setSelected(undefined);
    setPath(location);
    setQuery(filter);
    const request = { path: location, action, extensions, query: filter, after: cursors.at(-1) };
    invoke<Listing>("picker_list", { request })
      .then((next) => {
        if (id !== generation.current) return;
        if (next.chosen) {
          close(next.path);
          return;
        }
        if (back) setHistory((previous) => previous.slice(0, -1));
        else if (listing && next.path !== listing.path) {
          setHistory((previous) => [...previous.slice(-63), listing.path]);
        }
        setListing(next);
        setPages(cursors);
        setPath(next.path);
        setBusy(false);
        list.current?.scrollTo(0, 0);
      })
      .catch((reason) => {
        if (id !== generation.current) return;
        setError(String(reason));
        setBusy(false);
      });
  }

  useLayoutEffect(() => {
    modal.current?.showModal();
    address.current?.focus();
    address.current?.select();
  }, []);

  useEffect(() => {
    const id = generation.current;
    invoke<Location[]>("picker_locations")
      .then((locations) => {
        setPlaces(locations);
        if (id !== generation.current || initial) return;
        const home = locations.find((p) => p.label === "Home") ?? locations[0];
        if (home) load(home.path, "initial");
      })
      .catch((e) => {
        if (id === generation.current) setError(String(e));
      });
    // Never automatically connect to a network share from a saved case.
    if (initial && !/^[\\/]{2}/.test(initial)) load(initial, "initial");
    return () => {
      generation.current++;
      window.clearTimeout(timer.current);
    };
  }, []);

  function filterNames(value: string) {
    stopWaiting();
    setQuery(value);
    setSelected(undefined);
    if (!listing) return;
    setBusy(true);
    timer.current = window.setTimeout(() => load(listing.path, "browse", value), 200);
  }

  function enter(item: Item) {
    if (listing) load(child(listing.path, item.name), item.folder ? "browse" : "choose");
  }

  const showList = listing && !busy && !error && !changed;
  const previous = history.at(-1);
  const goBack = () => {
    if (listing && (error || changed)) load(listing.path);
    else if (previous) load(previous, "browse", "", [], true);
  };
  const last = listing?.items.at(-1);
  return (
    <dialog
      className="path-picker"
      ref={modal}
      aria-labelledby="path-heading"
      onKeyDown={(event) => {
        if (event.altKey && event.key === "ArrowLeft") {
          event.preventDefault();
          goBack();
        }
        if (event.ctrlKey && event.key.toLowerCase() === "l") {
          event.preventDefault();
          address.current?.focus();
          address.current?.select();
        }
      }}
      onCancel={(event) => {
        event.preventDefault();
        close(null);
      }}
    >
      <div className="pp-heading">
        <FolderOpen size={18} />
        <h2 id="path-heading">{title}</h2>
        <button
          type="button"
          className="pp-windows"
          disabled={nativeOpen}
          onClick={() => void openWindowsDialog()}
        >
          <PanelsTopLeft size={14} />
          Use Windows dialog
        </button>
        <button aria-label="Close browser" onClick={() => close(null)}>
          <X size={17} />
        </button>
      </div>
      <div className="pp-toolbar">
        <button
          aria-label="Back"
          title="Back (Alt+Left)"
          onClick={goBack}
          disabled={!previous && !(listing && (error || changed))}
        >
          <ChevronLeft size={17} />
        </button>
        <button
          aria-label="Parent folder"
          title="Parent folder"
          disabled={!listing?.parent}
          onClick={() => listing?.parent && load(listing.parent)}
        >
          <ArrowUp size={16} />
        </button>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (path.trim()) load(path);
          }}
        >
          <input
            ref={address}
            value={path}
            spellCheck={false}
            aria-label="Location"
            placeholder="Enter a full path"
            onChange={(e) => {
              stopWaiting();
              setSelected(undefined);
              setError("");
              setQuery("");
              setNativeFailed(false);
              setPath(e.target.value);
            }}
          />
          <button aria-label="Go to location" title="Go to location" disabled={!path.trim()}>
            <ArrowRight size={16} />
          </button>
        </form>
        <div className="pp-filter">
          <Search size={15} />
          <input
            type="search"
            placeholder="Filter by name"
            aria-label="Filter by name"
            disabled={!listing || changed}
            value={query}
            onChange={(e) => filterNames(e.target.value)}
          />
        </div>
      </div>
      <div className="pp-body">
        <div className="pp-places">
          {["Shortcuts", "Drives"].map((label, i) => (
            <div key={label}>
              <div className="pp-label">{label}</div>
              {places
                .filter((p) => p.drive === !!i)
                .map((p) => {
                  const Icon = placeIcons[p.label as keyof typeof placeIcons] ?? HardDrive;
                  return (
                    <button
                      key={p.label}
                      title={p.path}
                      aria-current={listing?.path === p.path}
                      onClick={() => load(p.path)}
                    >
                      <Icon size={15} />
                      {p.label}
                    </button>
                  );
                })}
            </div>
          ))}
        </div>
        <div className="pp-content">
          <div className="pp-label pp-columns">
            <span>Name</span>
            <span>Type</span>
          </div>
          <div
            className="pp-list"
            ref={list}
            aria-busy={busy}
            onKeyDown={(e) => {
              if (e.key === "Backspace" && listing?.parent) load(listing.parent);
              if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
              e.preventDefault();
              const row = e.target as HTMLElement;
              const next = e.key === "ArrowDown" ? row.nextElementSibling : row.previousElementSibling;
              if (next instanceof HTMLButtonElement) {
                next.focus();
                next.click();
              }
            }}
          >
            {busy && (
              <div className="pp-hint" role="status">
                Reading location…
              </div>
            )}
            {error && (
              <div className="pp-hint" role="alert">
                {error}
              </div>
            )}
            {(!listing || changed) && !busy && !error && (
              <div className="pp-hint">
                {path.trim()
                  ? "Press Enter to open this location."
                  : "Choose a location or enter a path above."}
              </div>
            )}
            {showList && listing.items.length === 0 && (
              <div className="pp-hint">
                {query
                  ? "No matching names."
                  : folders
                    ? "No subfolders."
                    : "No folders or supported files here."}
              </div>
            )}
            {showList &&
              listing.items.map((item) => {
                const Icon = item.folder ? Folder : File;
                return (
                  <button
                    key={item.name}
                    className="pp-columns"
                    title={item.name}
                    aria-label={item.name}
                    aria-pressed={selected === item}
                    tabIndex={selected === item || (!selected && listing.items[0] === item) ? 0 : -1}
                    onClick={() => {
                      setSelected(item);
                      setNativeFailed(false);
                      setPath(listing.path);
                    }}
                    onDoubleClick={() => enter(item)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        enter(item);
                      }
                    }}
                  >
                    <span>
                      <Icon size={16} />
                      <b>{item.name}</b>
                    </span>
                    <span>{item.folder ? "Folder" : item.name.split(".").pop()?.toUpperCase()}</span>
                  </button>
                );
              })}
          </div>
          <div className="pp-meta">
            <span>
              {folders ? "Folders" : extensions.map((ext) => "." + ext).join("  ")}
              {showList && listing.skipped > 0 && " · " + listing.skipped + " unreadable"}
            </span>
            {showList && (pages.length > 0 || listing.more) && (
              <>
                <button
                  aria-label="Previous page"
                  disabled={!pages.length}
                  onClick={() => load(listing.path, "browse", query, pages.slice(0, -1))}
                >
                  <ChevronLeft size={15} />
                </button>
                {pages.length + 1}
                <button
                  aria-label="Next page"
                  disabled={!listing.more}
                  onClick={() => last && load(listing.path, "browse", query, [...pages, last])}
                >
                  <ChevronRight size={15} />
                </button>
              </>
            )}
          </div>
        </div>
      </div>
      <div className="pp-bottom">
        {nativeFailed ? (
          <span className="pp-notice" role="status">
            Windows couldn’t open its dialog. You can keep browsing here.
          </span>
        ) : (
          <span title={target}>{selected?.name ?? (folders ? path : "")}</span>
        )}
        <button onClick={() => close(null)}>Cancel</button>
        <button
          className="pp-primary"
          disabled={busy || !target || (!folders && !selected && !changed)}
          onClick={() => load(target, "choose")}
        >
          {folders ? "Select folder" : selected?.folder ? "Open folder" : "Open"}
        </button>
      </div>
    </dialog>
  );
}
