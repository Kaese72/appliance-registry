package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Kaese72/appliance-registry/internal/appliancewebapp"
	"github.com/Kaese72/appliance-registry/internal/config"
	"github.com/Kaese72/appliance-registry/internal/k8ssecrets"
	"github.com/Kaese72/appliance-registry/internal/logging"
	"github.com/Kaese72/appliance-registry/internal/persistence/mariadb"
	"github.com/Kaese72/appliance-registry/internal/tokens"
	"github.com/Kaese72/appliance-registry/internal/userregistry"
	"github.com/Kaese72/cloud-user-registry/cloudtoken"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humamux"
	"github.com/gorilla/mux"

	"github.com/Kaese72/huemie-lib/telemetry"
	_ "github.com/go-sql-driver/mysql"
)

func main() {
	shutdownTelemetry := telemetry.Setup(context.Background(), "appliance-registry")
	defer shutdownTelemetry(context.Background())

	if err := config.Loaded.Validate(); err != nil {
		logging.Error(err.Error(), context.TODO())
		os.Exit(1)
	}

	dbPersistence, err := mariadb.NewMariadbPersistence(config.Loaded.Database)
	if err != nil {
		logging.Error(err.Error(), context.Background())
		os.Exit(1)
	}

	publicKey, err := cloudtoken.LoadPublicKeyFromFile(config.Loaded.Auth.UseTokenRSAPublicKeyPath)
	if err != nil {
		logging.Error("failed to load RSA public key: "+err.Error(), context.Background())
		os.Exit(1)
	}

	secretWriter := k8ssecrets.NewSecretWriter(config.Loaded.Kubernetes.Namespace, config.Loaded.Kubernetes.ApiserverProxyURL)
	claimTokenExpiry := time.Duration(config.Loaded.Auth.ClaimTokenExpiryMinutes) * time.Minute
	exchangeCodeExpiry := time.Duration(config.Loaded.Auth.ExchangeCodeExpiryMinutes) * time.Minute

	app := appliancewebapp.NewWebApp(
		dbPersistence,
		publicKey,
		tokens.ParseTokenList(config.Loaded.Auth.PluginTokens),
		claimTokenExpiry,
		exchangeCodeExpiry,
		config.Loaded.Hostname.BaseDomain,
		secretWriter,
		userregistry.NewClient(config.Loaded.UserRegistry.BaseURL, config.Loaded.UserRegistry.ServiceAccountTokenPath),
	)

	router := mux.NewRouter()
	humaConfig := huma.DefaultConfig("appliance-registry", "1.0.0")
	humaConfig.OpenAPIPath = "/service/appliance-registry/openapi"
	humaConfig.DocsPath = "/service/appliance-registry/docs"
	api := humamux.New(router, humaConfig)

	huma.Post(api, "/service/appliance-registry/v0/appliances", app.Register)
	huma.Get(api, "/service/appliance-registry/v0/appliances", app.ListAppliances)
	huma.Post(api, "/service/appliance-registry/v0/appliances/enroll", app.Enroll)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/claim", app.Claim)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/enroll/redeem", app.EnrollRedeem)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/login-code", app.CreateLoginCode)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/login-code/redeem", app.RedeemLoginCode)
	huma.Get(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/access/{userId:[0-9]+}", app.CheckAccess)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/revoke", app.Revoke)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/rotate", app.RotateSecret)
	huma.Post(api, "/service/appliance-registry/v0/appliances/{applianceId:[0-9]+}/secret/rotate", app.RotateOwnSecret)
	// Platform admin endpoints - see the README's "Platform admins".
	huma.Get(api, "/service/appliance-registry/v0/admin/appliances", app.AdminListAppliances)
	huma.Delete(api, "/service/appliance-registry/v0/admin/appliances/{applianceId:[0-9]+}", app.AdminDeleteAppliance)

	huma.Post(api, "/service/appliance-registry/v0/argocd-plugin/api/v1/getparams.execute", app.PluginGetParams)

	if err := http.ListenAndServe(fmt.Sprintf(":%d", config.Loaded.Port), telemetry.Router(router)); err != nil {
		logging.Error(err.Error(), context.TODO())
	}
}
