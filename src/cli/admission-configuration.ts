const automaticMemberAdmissionVariable = "ARTIFACT_SERVER_AUTO_ADMIT_MEMBERS";

/**
 * Read whether verified provider identities become members on first login.
 * Off unless the variable is exactly `true`; any value other than `true` or
 * `false` refuses startup.
 */
export function loadAutomaticMemberAdmission(
  environment: NodeJS.ProcessEnv,
): boolean {
  const value = environment[automaticMemberAdmissionVariable] ?? "false";
  if (value !== "true" && value !== "false") {
    throw new Error(`${automaticMemberAdmissionVariable} must be true or false.`);
  }
  return value === "true";
}
