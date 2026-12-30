document.addEventListener("DOMContentLoaded", () => {

    const splash = document.createElement("div");
    splash.id = "vyora-splash";

    splash.innerHTML = `
        <div class="splash-content">
            <div class="splash-logo">VYORA</div>
            <div class="splash-line"></div>
            <p>INITIALIZING SECURE ENVIRONMENT</p>
            <div class="loading-track">
                <div class="loading-progress"></div>
            </div>
            <span class="loading-text">0%</span>
        </div>
    `;

    document.body.appendChild(splash);

    const progress = splash.querySelector(".loading-progress");
    const text = splash.querySelector(".loading-text");

    let count = 0;

    const timer = setInterval(() => {
        count += 2;

        progress.style.width = count + "%";
        text.textContent = count + "%";

        if (count >= 100) {
            clearInterval(timer);

            setTimeout(() => {
                splash.classList.add("splash-hidden");

                setTimeout(() => splash.remove(), 1000);
            }, 300);
        }
    }, 35);

});