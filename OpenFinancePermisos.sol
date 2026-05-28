// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * OpenFinancePermisos
 *
 * Contrato de permisos inspirado en el esquema de Open Finance del Decreto 1297/2023
 * de Colombia. Permite a un usuario (titular) delegar acceso de lectura a su
 * "portafolio tokenizado" a terceros (delegados), con funcion de revocacion atomica
 * e individual.
 *
 * Casos de uso:
 *   - Un PSAV (Proveedor de Servicios de Acceso a la Informacion) solicita acceso
 *     al portafolio del usuario para calcular riesgo de concentracion.
 *   - Un asesor financiero solicita acceso temporal con fecha de vencimiento.
 *   - El usuario revoca acceso en cualquier momento sin depender de un intermediario.
 *
 * Limitaciones de diseno:
 *   - Este contrato gestiona permisos, no activos. El portafolio tokenizado
 *     es referenciado por un identificador externo (portfolioId) que apunta
 *     a datos off-chain o a otro contrato ERC-20/ERC-721.
 *   - Ley 1581/2012 (Habeas Data): los datos personales no se almacenan on-chain.
 *     Solo se almacena quien tiene permiso de acceso y por cuanto tiempo.
 */

contract OpenFinancePermisos {

    // =========================================================================
    // Estructuras de datos
    // =========================================================================

    struct Permiso {
        address delegado;
        uint256 expiracion;     // timestamp Unix, 0 = sin expiracion definida
        bool activo;
        string nivelAcceso;     // "LECTURA", "LECTURA_SALDO", "LECTURA_MOVIMIENTOS"
        uint256 fechaConcesion;
    }

    struct Portafolio {
        address titular;
        bytes32 portfolioId;    // hash del identificador externo (ej. keccak256(cedula))
        bool activo;
        uint256 fechaRegistro;
    }

    // =========================================================================
    // Estado del contrato
    // =========================================================================

    address public administrador;

    mapping(address => Portafolio) public portafolios;

    // titular => delegado => Permiso
    mapping(address => mapping(address => Permiso)) public permisos;

    // titular => lista de delegados
    mapping(address => address[]) private _delegadosPorTitular;

    // delegado => lista de titulares que le han dado acceso
    mapping(address => address[]) private _titularesPorDelegado;

    uint256 public totalPortafoliosRegistrados;
    uint256 public totalPermisosOtorgados;
    uint256 public totalPermisosRevocados;

    // =========================================================================
    // Eventos
    // =========================================================================

    event PortafolioRegistrado(
        address indexed titular,
        bytes32 indexed portfolioId,
        uint256 timestamp
    );

    event AccesoDelegado(
        address indexed titular,
        address indexed delegado,
        string nivelAcceso,
        uint256 expiracion,
        uint256 timestamp
    );

    event AccesoRevocado(
        address indexed titular,
        address indexed delegado,
        uint256 timestamp
    );

    event AccesoConsultado(
        address indexed titular,
        address indexed consultante,
        bool tieneAcceso,
        uint256 timestamp
    );

    event PortafolioDesactivado(
        address indexed titular,
        uint256 timestamp
    );

    // =========================================================================
    // Modificadores
    // =========================================================================

    modifier soloTitular() {
        require(
            portafolios[msg.sender].titular == msg.sender,
            "Solo el titular puede ejecutar esta accion"
        );
        require(
            portafolios[msg.sender].activo,
            "El portafolio no esta activo"
        );
        _;
    }

    modifier portafolioActivo(address _titular) {
        require(
            portafolios[_titular].titular == _titular,
            "El portafolio no existe"
        );
        require(
            portafolios[_titular].activo,
            "El portafolio no esta activo"
        );
        _;
    }

    modifier nivelValido(string memory _nivel) {
        require(
            keccak256(bytes(_nivel)) == keccak256(bytes("LECTURA")) ||
            keccak256(bytes(_nivel)) == keccak256(bytes("LECTURA_SALDO")) ||
            keccak256(bytes(_nivel)) == keccak256(bytes("LECTURA_MOVIMIENTOS")),
            "Nivel de acceso invalido"
        );
        _;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    constructor() {
        administrador = msg.sender;
    }

    // =========================================================================
    // Funciones principales
    // =========================================================================

    /**
     * Registra un nuevo portafolio tokenizado.
     * El portfolioId es el keccak256 de un identificador externo unico
     * (ej. numero de documento o UUID del usuario en el sistema bancario).
     * No se almacena el identificador en texto plano para cumplir con
     * la Ley 1581/2012 de proteccion de datos personales.
     */
    function registrarPortafolio(bytes32 _portfolioId) external {
        require(
            portafolios[msg.sender].titular == address(0),
            "Ya existe un portafolio registrado para esta direccion"
        );
        require(_portfolioId != bytes32(0), "portfolioId no puede ser cero");

        portafolios[msg.sender] = Portafolio({
            titular: msg.sender,
            portfolioId: _portfolioId,
            activo: true,
            fechaRegistro: block.timestamp
        });

        totalPortafoliosRegistrados++;

        emit PortafolioRegistrado(msg.sender, _portfolioId, block.timestamp);
    }

    /**
     * Delega acceso de lectura a un tercero (delegado).
     * El titular puede especificar un timestamp de expiracion.
     * Si _expiracion es 0, el permiso no tiene fecha de vencimiento definida
     * pero puede ser revocado en cualquier momento.
     *
     * Inspirado en el modelo de consentimiento del Decreto 1297/2023:
     * el usuario autoriza explicitamente y puede retirar esa autorizacion.
     */
    function delegarAcceso(
        address _delegado,
        string memory _nivelAcceso,
        uint256 _expiracion
    )
        external
        soloTitular
        nivelValido(_nivelAcceso)
    {
        require(_delegado != address(0), "Direccion de delegado invalida");
        require(_delegado != msg.sender, "El titular no puede delegarse acceso a si mismo");
        require(
            _expiracion == 0 || _expiracion > block.timestamp,
            "La fecha de expiracion debe ser futura"
        );

        bool eraActivo = permisos[msg.sender][_delegado].activo;

        permisos[msg.sender][_delegado] = Permiso({
            delegado: _delegado,
            expiracion: _expiracion,
            activo: true,
            nivelAcceso: _nivelAcceso,
            fechaConcesion: block.timestamp
        });

        if (!eraActivo) {
            _delegadosPorTitular[msg.sender].push(_delegado);
            _titularesPorDelegado[_delegado].push(msg.sender);
            totalPermisosOtorgados++;
        }

        emit AccesoDelegado(
            msg.sender,
            _delegado,
            _nivelAcceso,
            _expiracion,
            block.timestamp
        );
    }

    /**
     * Revoca el acceso de un delegado especifico.
     * La revocacion es atomica e inmediata: en el mismo bloque en que se
     * ejecuta, el delegado pierde acceso. Esto es la ventaja fundamental
     * sobre los sistemas bancarios tradicionales donde la revocacion
     * puede tardar horas o dias en propagarse.
     */
    function revocarAcceso(address _delegado) external soloTitular {
        require(
            permisos[msg.sender][_delegado].activo,
            "No existe un permiso activo para este delegado"
        );

        permisos[msg.sender][_delegado].activo = false;
        totalPermisosRevocados++;

        emit AccesoRevocado(msg.sender, _delegado, block.timestamp);
    }

    /**
     * Revoca todos los permisos activos del titular de una sola vez.
     * Util ante una situacion de emergencia o cambio de proveedor de servicios.
     */
    function revocarTodosLosAccesos() external soloTitular {
        address[] memory delegados = _delegadosPorTitular[msg.sender];
        uint256 revocados = 0;

        for (uint256 i = 0; i < delegados.length; i++) {
            if (permisos[msg.sender][delegados[i]].activo) {
                permisos[msg.sender][delegados[i]].activo = false;
                totalPermisosRevocados++;
                revocados++;
                emit AccesoRevocado(msg.sender, delegados[i], block.timestamp);
            }
        }

        require(revocados > 0, "No habia permisos activos para revocar");
    }

    /**
     * Desactiva completamente el portafolio del titular.
     * Todos los permisos activos quedan automaticamente invalidos
     * porque el modificador portafolioActivo fallara en las consultas.
     */
    function desactivarPortafolio() external soloTitular {
        portafolios[msg.sender].activo = false;
        emit PortafolioDesactivado(msg.sender, block.timestamp);
    }

    // =========================================================================
    // Funciones de consulta (view)
    // =========================================================================

    /**
     * Verifica si un consultante tiene acceso activo y vigente al portafolio
     * de un titular. Esta es la funcion que llamaria un PSAV antes de
     * acceder a los datos financieros del usuario.
     *
     * Retorna (tieneAcceso, nivelAcceso, expiracion).
     * Si tieneAcceso es false, el PSAV no debe acceder a los datos.
     */
    function verificarAcceso(address _titular, address _consultante)
        external
        portafolioActivo(_titular)
        returns (bool, string memory, uint256)
    {
        Permiso memory p = permisos[_titular][_consultante];

        bool vigente = p.activo &&
            (p.expiracion == 0 || p.expiracion > block.timestamp);

        emit AccesoConsultado(_titular, _consultante, vigente, block.timestamp);

        if (vigente) {
            return (true, p.nivelAcceso, p.expiracion);
        } else {
            return (false, "", 0);
        }
    }

    /**
     * Version view (sin emitir evento) para consultas off-chain.
     */
    function tieneAccesoView(address _titular, address _consultante)
        external
        view
        returns (bool tieneAcceso, string memory nivelAcceso, uint256 expiracion)
    {
        if (!portafolios[_titular].activo) {
            return (false, "", 0);
        }

        Permiso memory p = permisos[_titular][_consultante];
        bool vigente = p.activo &&
            (p.expiracion == 0 || p.expiracion > block.timestamp);

        if (vigente) {
            return (true, p.nivelAcceso, p.expiracion);
        }
        return (false, "", 0);
    }

    /**
     * Retorna todos los delegados activos de un titular.
     * Util para que el usuario visualice quien tiene acceso a su portafolio.
     */
    function listarDelegadosActivos(address _titular)
        external
        view
        portafolioActivo(_titular)
        returns (address[] memory delegadosActivos, string[] memory niveles, uint256[] memory expiraciones)
    {
        address[] memory todos = _delegadosPorTitular[_titular];
        uint256 count = 0;

        for (uint256 i = 0; i < todos.length; i++) {
            Permiso memory p = permisos[_titular][todos[i]];
            if (p.activo && (p.expiracion == 0 || p.expiracion > block.timestamp)) {
                count++;
            }
        }

        delegadosActivos = new address[](count);
        niveles          = new string[](count);
        expiraciones     = new uint256[](count);

        uint256 idx = 0;
        for (uint256 i = 0; i < todos.length; i++) {
            Permiso memory p = permisos[_titular][todos[i]];
            if (p.activo && (p.expiracion == 0 || p.expiracion > block.timestamp)) {
                delegadosActivos[idx] = todos[i];
                niveles[idx]          = p.nivelAcceso;
                expiraciones[idx]     = p.expiracion;
                idx++;
            }
        }
    }

    /**
     * Retorna todos los portafolios a los que un delegado tiene acceso activo.
     * Util para que un PSAV consulte su lista de autorizaciones vigentes.
     */
    function listarPortafoliosAccesibles(address _delegado)
        external
        view
        returns (address[] memory titulares, string[] memory niveles)
    {
        address[] memory todos = _titularesPorDelegado[_delegado];
        uint256 count = 0;

        for (uint256 i = 0; i < todos.length; i++) {
            address t = todos[i];
            Permiso memory p = permisos[t][_delegado];
            if (portafolios[t].activo && p.activo &&
                (p.expiracion == 0 || p.expiracion > block.timestamp)) {
                count++;
            }
        }

        titulares = new address[](count);
        niveles   = new string[](count);

        uint256 idx = 0;
        for (uint256 i = 0; i < todos.length; i++) {
            address t = todos[i];
            Permiso memory p = permisos[t][_delegado];
            if (portafolios[t].activo && p.activo &&
                (p.expiracion == 0 || p.expiracion > block.timestamp)) {
                titulares[idx] = t;
                niveles[idx]   = p.nivelAcceso;
                idx++;
            }
        }
    }

    /**
     * Retorna el detalle de un permiso especifico.
     */
    function detallePermiso(address _titular, address _delegado)
        external
        view
        returns (
            bool activo,
            string memory nivelAcceso,
            uint256 expiracion,
            uint256 fechaConcesion,
            bool expirado
        )
    {
        Permiso memory p = permisos[_titular][_delegado];
        bool exp = p.expiracion != 0 && p.expiracion <= block.timestamp;
        return (p.activo, p.nivelAcceso, p.expiracion, p.fechaConcesion, exp);
    }

    /**
     * Retorna estadisticas globales del contrato.
     */
    function estadisticasGlobales()
        external
        view
        returns (
            uint256 portafolios_,
            uint256 otorgados_,
            uint256 revocados_,
            uint256 vigentes_
        )
    {
        return (
            totalPortafoliosRegistrados,
            totalPermisosOtorgados,
            totalPermisosRevocados,
            totalPermisosOtorgados - totalPermisosRevocados
        );
    }
}
