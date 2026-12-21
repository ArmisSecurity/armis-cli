package install

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
)

const (
	validateTimeout    = 15 * time.Second
	validationHelpText = "Check that your Client ID and Secret are correct.\n" +
		"You can find them in the Armis platform under Settings > API Credentials."
)

// ValidateCredentials performs a token exchange to verify the credentials are
// valid, and returns the region the token was issued for ("" when the server
// names none). It honors ARMIS_API_URL and the region from SetRegion (or
// ARMIS_REGION) to select the endpoint.
// Returns a user-friendly error on failure.
func ValidateCredentials(clientID, clientSecret string) (string, error) {
	return validateCredentialsWithURL(clientID, clientSecret, resolveBaseURL())
}

func resolveBaseURL() string {
	if override := os.Getenv("ARMIS_API_URL"); override != "" {
		return override // armis:ignore cwe:918 reason:operator-configured env var; HTTPS enforced by auth.NewAuthClient
	}
	// The region path is allowlisted in auth.RegionalBaseURL (no host interpolation), so it needs no suppression.
	return auth.RegionalBaseURL(configuredRegion())
}

func validateCredentialsWithURL(clientID, clientSecret, baseURL string) (string, error) {
	// armis:ignore cwe:295 reason:second param is debug flag, not TLS verification; http.Client validates certs by default
	client, err := auth.NewAuthClient(baseURL, false)
	if err != nil {
		return "", fmt.Errorf("failed to initialize auth client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), validateTimeout)
	defer cancel()

	result, err := client.Authenticate(ctx, clientID, clientSecret, nil)
	if err != nil {
		var authErr *auth.AuthError
		if errors.As(err, &authErr) && authErr.StatusCode == http.StatusUnauthorized {
			return "", fmt.Errorf("authentication failed: %w\n%s", err, validationHelpText)
		}
		return "", fmt.Errorf("authentication failed: %w", err)
	}
	region := result.Region
	if claimed := auth.TokenRegion(result.Token); claimed != "" {
		region = claimed
	}
	return region, nil
}
