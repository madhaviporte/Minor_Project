import { useState } from "react";

import Icon from "./Icon";

/**
 * Password field. The password stays in React state and is used only by the
 * encryption/decryption functions in the browser - it is never sent anywhere.
 */
function PasswordInput({
    password,
    onPasswordChange,
    disabled,
    label = "Password",
    placeholder = "At least 8 characters",
    note
}) {
    const [visible, setVisible] = useState(false);

    return (
        <label className="field">
            <span className="field-label">{label}</span>

            <span className="input-wrap">
                <Icon name="key" size={17} className="input-icon" />

                <input
                    className="password-input"
                    type={visible ? "text" : "password"}
                    placeholder={placeholder}
                    autoComplete="off"
                    value={password}
                    onChange={(event) => onPasswordChange(event.target.value)}
                    disabled={disabled}
                    aria-label={label}
                />

                <button
                    type="button"
                    className="input-suffix"
                    onClick={() => setVisible((current) => !current)}
                    disabled={disabled}
                    aria-label={visible ? "Hide password" : "Show password"}
                    title={visible ? "Hide password" : "Show password"}
                >
                    <Icon name={visible ? "eyeOff" : "eye"} size={17} />
                </button>
            </span>

            {note && <span className="field-note">{note}</span>}
        </label>
    );
}

export default PasswordInput;
