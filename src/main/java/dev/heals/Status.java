package dev.heals;

/**
 * The link's state: "disconnected", "connecting" or "ready", the session,
 * how many signals are buffered, how many batches wait for an ack, and how
 * many treatment results wait for one (protocol 1.4).
 */
public record Status(String state, String session, int buffered, int pending, int unackedResults) {}
