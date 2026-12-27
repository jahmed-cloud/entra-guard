# Deploy EntraGuard to Azure

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjahmed-cloud%2Fentra-guard%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)

The button opens the Azure portal with a form. It creates one Ubuntu VM that runs the published images, with an HTTPS certificate that is issued and renewed automatically (Caddy and Let's Encrypt).

## Before you click

1. Create the app registration EntraGuard scans with: run [`Setup-EntraGuardSPN.ps1`](../../Setup-EntraGuardSPN.ps1) or follow [Azure App Registration Setup](../../README.md#azure-app-registration-setup).
2. Have your public IP address ready. Only that address (or CIDR range) can open the dashboard.

## The form

| Field | What to enter |
|---|---|
| Resource group | Create a **new** one, so that deleting it removes everything |
| Client Id, Client Secret | From the app registration |
| Dashboard Password | For the `admin` user: at least 12 characters, no single quotes |
| Allowed Source Ip | Your public IP, for example `203.0.113.7` |
| Everything else | The defaults are fine. If Azure says the VM size isn't available, choose another size or region |

When the deployment finishes, open the **Outputs** tab for `dashboardUrl`. The VM still needs about five minutes to install Docker and start.

## What it costs

The VM, its disk and the public IP address are billed for as long as they exist. Check the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) for your region. To stop all charges, delete the resource group.

## Microsoft sign-in

Because the deployment has HTTPS, Microsoft sign-in can work. Add the `microsoftSignInRedirectUri` output to the app registration under **Authentication → Add a platform → Web**, then assign the [app roles](../../README.md#authentication).

## Good to know

- Port 443 is open only to the address you entered. Port 80 is open to everyone because certificate renewal needs it; it only redirects to HTTPS. SSH is not open.
- The client secret and dashboard password are stored on the VM, in `/opt/entra-guard/.env` and in the VM's provisioning data. Only root can read them there, so treat admin access to the VM as access to those secrets.
- To run a command on the VM, use **Run command → RunShellScript** in the portal:
  - Update: `cd /opt/entra-guard && docker compose pull && docker compose up -d`
  - Status: `cd /opt/entra-guard && docker compose ps`
  - Setup log: `tail -50 /var/log/cloud-init-output.log`
- If your IP address changes, edit the `dashboard-https` rule in the `entraguard` network security group.
- Data lives on the VM's disk. Back it up with `docker exec entra-guard-db pg_dump -U cspm_user cspm`.
