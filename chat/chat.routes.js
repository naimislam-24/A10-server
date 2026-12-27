// ======================================
// Chat routes — mounted as /api/chat
// ======================================
//
// The existing backend keeps every route family in a folder next to index.js,
// so the AI Health Assistant follows the same shape:
//
//   chat/chat.routes.js       → route definitions
//   chat/chat.controller.js   → validation, orchestration, MongoDB doctors
//   chat/gemini.service.js    → server-side Gemini configuration + calls
//
// `createChatRouter` receives the shared `user` / `reviews` collections and
// the existing Better Auth middleware from index.js instead of opening its
// own database connection or duplicating authentication.

import { Router } from "express";

import { createChatController } from "./chat.controller.js";

/**
 * @param {{ userCollection: import("mongodb").Collection, reviewsCollection: import("mongodb").Collection, verifyAuthenticatedUser: import("express").RequestHandler }} deps
 */
export function createChatRouter({
  userCollection,
  reviewsCollection,
  verifyAuthenticatedUser,
}) {
  const chatRouter = Router();

  const { handleChat } = createChatController({
    userCollection,
    reviewsCollection,
  });

  // Every CareSync role (patient, doctor, admin) may use the assistant; the
  // middleware resolves the Better Auth JWT to the caller's own record.
  chatRouter.post("/", verifyAuthenticatedUser, handleChat);

  return chatRouter;
}
