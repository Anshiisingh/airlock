"use server";

import { revalidatePath } from "next/cache";
import { api } from "@/lib/api";

export async function decide(formData: FormData): Promise<void> {
  const id = String(formData.get("id") ?? "");
  const approved = formData.get("decision") === "approve";
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new Error("invalid approval id");
  await api.decide(id, approved);
  revalidatePath("/approvals");
}
