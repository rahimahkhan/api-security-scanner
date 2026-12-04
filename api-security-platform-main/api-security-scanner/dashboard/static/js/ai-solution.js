(function () {
    function language() {
        var lang = (navigator.language || "en").slice(0, 2).toLowerCase();
        return ["en", "ur", "ar", "es"].indexOf(lang) >= 0 ? lang : "en";
    }

    document.querySelectorAll(".ai-solution-btn").forEach(function (button) {
        button.addEventListener("click", function () {
            var findingId = button.getAttribute("data-finding-id");
            var output = button.parentElement.querySelector(".ai-solution-output");
            if (!findingId || !output) return;

            button.disabled = true;
            button.textContent = "Generating AI solution…";
            output.hidden = false;
            output.innerHTML = "<p>AI is preparing fix steps for this vulnerability…</p>";

            fetch("/api/findings/" + encodeURIComponent(findingId) + "/ai-solution", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ language: language() })
            }).then(function (response) {
                return response.json().then(function (data) {
                    if (!response.ok || data.status !== "ok") {
                        throw new Error(data.message || "Could not generate a solution.");
                    }
                    return data;
                });
            }).then(function (data) {
                output.innerHTML = data.solution_html;
                button.textContent = "Regenerate AI solution";
            }).catch(function () {
                output.innerHTML = "<p>Could not generate the AI solution right now. Please try again.</p>";
                button.textContent = "Get AI solution";
            }).finally(function () {
                button.disabled = false;
            });
        });
    });
})();
