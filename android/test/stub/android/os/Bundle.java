/* A stand-in for Android's class; see ../content/ContentProvider.java. A
 * value of another type is held as it is, as a manifest's number would be. */
package android.os;

import java.util.HashMap;
import java.util.Map;

public class Bundle {
	private final Map<String, Object> values = new HashMap<>();

	public void putString(String key, String value) { values.put(key, value); }
	public void putFloat(String key, float value) { values.put(key, value); }
	public boolean containsKey(String key) { return values.containsKey(key); }
	public String getString(String key) {
		final Object v = values.get(key);

		return v instanceof String ? (String)v : null;
	}
}
