document.addEventListener('DOMContentLoaded', () => {
    // --- 1. DEFINE METRIC VALUES ---
    const metricValues = {
        AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
        AC: { L: 0.77, H: 0.44 },
        UI: { N: 0.85, R: 0.62 },
        PR: {
            // Values are conditional on Scope
            U: { N: 0.85, L: 0.62, H: 0.27 }, // Unchanged
            C: { N: 0.85, L: 0.68, H: 0.50 }  // Changed
        },
        C: { H: 0.56, L: 0.22, N: 0.0 },
        I: { H: 0.56, L: 0.22, N: 0.0 },
        A: { H: 0.56, L: 0.22, N: 0.0 }
    };

    // --- 2. GET DOM ELEMENTS ---
    const form = document.getElementById('cvss-form');
    const exploitabilityScoreEl = document.getElementById('exploitability-score');
    const impactScoreEl = document.getElementById('impact-score');
    const baseScoreEl = document.getElementById('base-score');

    // --- 3. CALCULATION FUNCTION ---
    function calculateCvssScores() {
        // Helper function to get a selected radio button's value
        const getSelectedValue = (name) => {
            const selected = document.querySelector(`input[name="${name}"]:checked`);
            return selected ? selected.value : null;
        };

        // Get all current selections
        const selections = {
            AV: getSelectedValue('attackVector'),
            AC: getSelectedValue('attackComplexity'),
            PR: getSelectedValue('privilegesRequired'),
            UI: getSelectedValue('userInteraction'),
            S: getSelectedValue('scope'),
            C: getSelectedValue('confidentiality'),
            I: getSelectedValue('integrity'),
            A: getSelectedValue('availability')
        };

        // Check if all metrics have been selected. If not, do nothing.
        if (Object.values(selections).some(val => val === null)) {
            exploitabilityScoreEl.textContent = '-';
            impactScoreEl.textContent = '-';
            baseScoreEl.textContent = '-';
            return;
        }

        // --- Get Numerical Values ---
        const scopeValue = selections.S;
        const values = {
            AV: metricValues.AV[selections.AV],
            AC: metricValues.AC[selections.AC],
            UI: metricValues.UI[selections.UI],
            PR: metricValues.PR[scopeValue][selections.PR], // Conditional PR value
            C: metricValues.C[selections.C],
            I: metricValues.I[selections.I],
            A: metricValues.A[selections.A]
        };

        // --- Perform Calculations ---

        // Exploitability Score
        const exploitability = 8.22 * values.AV * values.AC * values.PR * values.UI;

        // Impact Sub-Score (ISS)
        const iss = 1 - ((1 - values.C) * (1 - values.I) * (1 - values.A));

        // Impact Score
        let impact;
        if (scopeValue === 'U') { // Scope Unchanged
            impact = 6.42 * iss;
        } else { // Scope Changed
            impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow((iss - 0.02), 15);
        }

        // Base Score
        let baseScore;
        if (impact <= 0) {
            baseScore = 0;
        } else {
            const roundup = (val) => Math.ceil(val * 10) / 10;
            if (scopeValue === 'U') { // Scope Unchanged
                baseScore = roundup(Math.min((impact + exploitability), 10));
            } else { // Scope Changed
                baseScore = roundup(Math.min(1.08 * (impact + exploitability), 10));
            }
        }
        
        // --- 4. UPDATE UI ---
        exploitabilityScoreEl.textContent = exploitability.toFixed(1);
        impactScoreEl.textContent = impact.toFixed(1);
        baseScoreEl.textContent = baseScore.toFixed(1);
    }

    // --- 5. ADD EVENT LISTENER ---
    // Listen for any change on the form to trigger the calculation
    form.addEventListener('change', calculateCvssScores);
});