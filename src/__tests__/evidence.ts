/**
 * Vitest's setup file, run in each test file: a test that fails carries what went wrong in the sandboxes open in its process while it ran (the requests refused or failed, the components that crashed and the lines they wrote on stderr), printed beside its own error and kept in the JUnit report. A test that passes adds nothing.
 */
import { evidence } from "@saeris/terrarium/vitest";

evidence();
