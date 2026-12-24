type ImageSummary = {
  verification?: { embedded_match: boolean | null; acquisition_errors: number };
  volumes: { skipped: number; issue?: string; recovery?: { warnings: string[] } }[];
};

type Discovery = {
  detected: Record<string, number>;
  unreadable: number;
  save_warning?: string;
  disk_image?: ImageSummary;
};

export function imageHint(path: string, importing = false) {
  if (/\.ex?01$/i.test(path.trim()))
    return "Open the first segment and keep all parts in the same folder." +
      (importing ? " VampHunt checks any stored acquisition hashes during import." : "");
  if (/\.(vmdk|a?vhdx?)$/i.test(path.trim()))
    return "For snapshots, choose the latest disk or its descriptor. Keep the parent disks and all parts together.";
  return "";
}

export function discoveryNotice(inventory: Discovery, summary: string) {
  const image = inventory.disk_image;
  if (image?.verification?.embedded_match === false) {
    return { tone: "error", text: "The disk image does not match its acquisition hash. Check the source image." } as const;
  }
  const warnings: string[] = [];
  if (inventory.unreadable) {
    warnings.push(`${inventory.unreadable.toLocaleString()} ${inventory.unreadable === 1 ? "file" : "files"} could not be read.`);
  }
  if (inventory.save_warning) warnings.push(inventory.save_warning);
  if (image?.verification?.acquisition_errors ||
      image?.volumes.some(v => v.issue || v.skipped || v.recovery?.warnings.length)) {
    warnings.push("Review the disk image details for skipped data or recovery warnings.");
  }
  const count = Object.values(inventory.detected).reduce((sum, n) => sum + n, 0);
  const found = count
    ? `${count.toLocaleString()} supported ${count === 1 ? "artifact" : "artifacts"} found.`
    : "No supported artifacts found. Check the evidence source.";
  return {
    tone: warnings.length || !count ? "warning" : "success",
    text: [summary, found, ...warnings].join(" "),
  } as const;
}

export function savedInventoryNotice(available: boolean, inventory?: Discovery | null) {
  if (!available) {
    return { tone: "warning", text: "Evidence files are unavailable. Reconnect the drive or choose a folder before parsing." } as const;
  }
  if (!inventory) {
    return { tone: "warning", text: "No inventory was saved. Refresh the inventory to discover files for parsing." } as const;
  }
  const result = discoveryNotice(inventory, "Saved inventory.");
  if (result.tone !== "success") return result;
  return { tone: "info", text: "Showing the last saved inventory. Refresh it if the evidence files have changed." } as const;
}

export function importFailure(error: unknown) {
  const text = String(error);
  const cancelled = text === "Disk image import stopped." ||
    text === "Disk image import stopped. No files were added to the case.";
  return { tone: cancelled ? "warning" : "error", text } as const;
}
