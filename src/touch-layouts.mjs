export const TOUCH_LAYOUT_LIMIT = 100;
export const TOUCH_LAYOUT_MAX_BYTES = 16 * 1024;
export const TOUCH_LAYOUTS_MAX_BYTES = TOUCH_LAYOUT_LIMIT * TOUCH_LAYOUT_MAX_BYTES + 1024;

const PRESET_FIELDS = new Set(["id", "name", "buttons", "builtIn"]);
const BUTTON_FIELDS = new Set([
  "id", "label", "action", "keyLabel", "comboLabels", "mouseButton", "stickLabels",
  "sprintShift", "stickAsWheel", "toggle", "aimDrag", "x", "y", "size", "opacity"
]);
const BUILT_IN_IDS = new Set(["default", "vrchat"]);
const ID_PATTERN = /^[a-zA-Z0-9_-]{1,96}$/;
const CONTROL_CHARACTERS = /[\x00-\x1f\x7f]/;

export function validTouchLayoutId(value) {
  return typeof value === "string" && ID_PATTERN.test(value) && !BUILT_IN_IDS.has(value);
}

function hasOnlyFields(value, fields) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).every(key => fields.has(key));
}

function isText(value, maxLength) {
  return typeof value === "string" && value.length <= maxLength && !CONTROL_CHARACTERS.test(value);
}

function isInRange(value, min, max) {
  return Number.isFinite(value) && value >= min && value <= max;
}

function isKeyList(value, maxLength) {
  return Array.isArray(value) && value.length <= maxLength && value.every(key => isText(key, 24));
}

function isValidButton(button) {
  return hasOnlyFields(button, BUTTON_FIELDS) && typeof button.id === "string" && ID_PATTERN.test(button.id)
    && isText(button.label, 32) && Number.isInteger(button.action) && isInRange(button.action, 0, 3)
    && isText(button.keyLabel, 24) && isKeyList(button.comboLabels, 6) && isKeyList(button.stickLabels, 4)
    && Number.isInteger(button.mouseButton) && isInRange(button.mouseButton, 0, 5)
    && ["sprintShift", "stickAsWheel", "toggle", "aimDrag"].every(key => !Object.hasOwn(button, key) || typeof button[key] === "boolean")
    && isInRange(button.x, 0, 1) && isInRange(button.y, 0, 1)
    && isInRange(button.size, 0.04, 0.4) && isInRange(button.opacity, 0.2, 1);
}

export function encodeTouchLayouts(presets) {
  if (!Array.isArray(presets)) return { error: "invalid" };
  if (presets.length > TOUCH_LAYOUT_LIMIT) return { error: "limit" };

  const presetIds = new Set();
  const serialized = [];
  for (const preset of presets) {
    if (!hasOnlyFields(preset, PRESET_FIELDS) || !validTouchLayoutId(preset.id)
        || presetIds.has(preset.id) || !isText(preset.name, 48) || !preset.name.trim()
        || (Object.hasOwn(preset, "builtIn") && preset.builtIn !== false)
        || !Array.isArray(preset.buttons) || preset.buttons.length > 100) return { error: "invalid" };

    const buttonIds = new Set();
    for (const button of preset.buttons) {
      if (!isValidButton(button) || buttonIds.has(button.id)) return { error: "invalid" };
      buttonIds.add(button.id);
    }
    const json = JSON.stringify(preset);
    if (Buffer.byteLength(json) > TOUCH_LAYOUT_MAX_BYTES) return { error: "size" };
    presetIds.add(preset.id);
    serialized.push(json);
  }
  return { json: "[" + serialized.join(",") + "]" };
}
