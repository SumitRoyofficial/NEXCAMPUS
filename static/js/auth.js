function togglePassword(inputId, buttonElement) {
    const passwordInput = document.getElementById(inputId);
    if (!passwordInput) return;

    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        buttonElement.textContent = "Hide";
    } else {
        passwordInput.type = "password";
        buttonElement.textContent = "Show";
    }
}