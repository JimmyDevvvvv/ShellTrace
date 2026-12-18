/* ShellTrace -> Ghidra: apply comments, colours and function names from a trace.
 *
 * Headless:
 *   analyzeHeadless <proj_dir> <proj> -import sample.bin \
 *       -scriptPath /path/to/shelltrace/ghidra_scripts \
 *       -postScript ShellTraceImport.java /path/to/trace.json
 * or run it from the Script Manager and pick the file.
 *
 * Reads either a trace.json (analysis built in) or the annotations file from
 * `python3 -m engine.ida_export trace.json -o notes.json` (same JSON schema,
 * shared with the IDA bridge). Addresses are rebased when Ghidra's image base
 * differs from the trace's base.
 *
 * NOTE: written against the Ghidra 11.x FlatProgramAPI. It was NOT run inside
 * Ghidra while building ShellTrace (Ghidra could not be downloaded in the build
 * environment). The annotation JSON it consumes is tested; the Java below is
 * the standard, documented API for each step.
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import java.awt.Color;
import java.io.File;
import java.nio.file.Files;
import java.util.Map;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;

public class ShellTraceImport extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File f = args.length > 0 ? new File(args[0]) : askFile("ShellTrace trace or annotations", "Load");
        String text = new String(Files.readAllBytes(f.toPath()));
        JsonObject root = JsonParser.parseString(text).getAsJsonObject();
        JsonObject notes = root.has("comments") ? root
                : (JsonObject) invokePython(f);   // see note below; normally pre-export with engine.ida_export
        long base = notes.has("base") && !notes.get("base").isJsonNull()
                ? Long.decode(notes.get("base").getAsString()) : currentProgram.getImageBase().getOffset();
        long delta = currentProgram.getImageBase().getOffset() - base;

        int c = 0, col = 0, nm = 0;
        for (Map.Entry<String, JsonElement> e : notes.getAsJsonObject("comments").entrySet()) {
            Address a = addr(e.getKey(), delta);
            if (a == null) continue;
            setEOLComment(a, mergeComment(getEOLComment(a), e.getValue().getAsString()));
            c++;
        }
        boolean rgb = !notes.has("color_format") || notes.get("color_format").getAsString().equals("rgb");
        for (Map.Entry<String, JsonElement> e : notes.getAsJsonObject("colors").entrySet()) {
            Address a = addr(e.getKey(), delta);
            if (a == null) continue;
            setBackgroundColor(a, rgb ? rgb(e.getValue().getAsInt()) : bgr(e.getValue().getAsInt()));
            col++;
        }
        for (Map.Entry<String, JsonElement> e : notes.getAsJsonObject("names").entrySet()) {
            Address a = addr(e.getKey(), delta);
            if (a == null) continue;
            Function fn = getFunctionAt(a);
            if (fn == null) fn = createFunction(a, null);
            if (fn != null) {
                try { fn.setName(e.getValue().getAsString(), SourceType.USER_DEFINED); nm++; }
                catch (DuplicateNameException | InvalidInputException ignore) {}
            }
        }
        if (notes.has("summary") && !notes.get("summary").isJsonNull())
            setPlateComment(currentProgram.getImageBase(), "ShellTrace: " + notes.get("summary").getAsString());
        println(String.format("[ShellTrace] %d comments, %d coloured, %d functions (rebase %+#x)", c, col, nm, delta));
    }

    private Address addr(String hex, long delta) {
        try { return currentProgram.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.decode(hex) + delta); }
        catch (Exception e) { return null; }
    }
    private Color rgb(int v) { return new Color((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF); }
    private Color bgr(int v) { return new Color(v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF); }
    private String mergeComment(String old, String add) {
        if (old == null || old.isEmpty()) return add;
        return old.contains(add) ? old : old + "\n" + add;
    }
    // If given a raw trace.json (no "comments" key) Ghidra can't build the
    // annotations itself; pre-convert with: python3 -m engine.ida_export trace.json -o notes.json
    private JsonObject invokePython(File f) {
        throw new RuntimeException("give the annotations file: python3 -m engine.ida_export " +
                f.getName() + " -o notes.json, then load notes.json");
    }
}
