# House in Step

Smarter automations for Home Assistant.

House in Step connects your Home Assistant to **My Home** in your House in Step account. An active account with My Home access is required. The service is currently in pilot.

## Get connected

1. [Open the repository in Home Assistant](https://my.home-assistant.io/redirect/hacs_repository/?owner=band123445&repository=house-in-step&category=integration) and install **House in Step**. Home Assistant 2026.11 and newer use Marketplace. Earlier versions use HACS when it is installed.
2. Open the new integration's setup and choose **Sign in with your browser**. Copy the House in Step address from your customer zone and choose which areas and device types to offer.
3. In House in Step, compare the code, choose the devices to share and confirm. Return to Home Assistant to finish.

The connection starts with read access. To allow commands, open the integration options in Home Assistant and turn on **Allow commands from My Home**, then set the control level in My Home. Home Assistant keeps its authentication locally and the integration connects over outbound HTTPS.

## Po polsku

Potrzebujesz aktywnego konta House in Step z dostępem do Mojego domu. Usługa jest obecnie w pilotażu.

1. [Otwórz repozytorium w Home Assistant](https://my.home-assistant.io/redirect/hacs_repository/?owner=band123445&repository=house-in-step&category=integration) i zainstaluj **House in Step**. Home Assistant 2026.11 i nowszy używa Marketplace. We wcześniejszych wersjach potrzebujesz HACS.
2. Otwórz kreator integracji i wybierz **Zaloguj się w przeglądarce**. Skopiuj adres House in Step ze Strefy i wskaż obszary oraz rodzaje urządzeń.
3. W House in Step porównaj kod, wybierz urządzenia do udostępnienia i potwierdź. Wróć do Home Assistant, żeby dokończyć konfigurację.

Początkowo House in Step odczytuje wybrane urządzenia. Jeśli chcesz nimi sterować, w opcjach integracji włącz **Zezwalaj na polecenia z Mojego domu** i ustaw zakres sterowania w Strefie. Home Assistant przechowuje dane logowania lokalnie i używa wychodzącego połączenia HTTPS.
