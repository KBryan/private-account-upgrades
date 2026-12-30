
// SPDX-License-Identifier: MIT

pragma solidity ^0.8.25;

/// @title Groth16 verifier template.
/// @notice Supports verifying Groth16 proofs over BLS12-381 using EIP-2537 precompiles.
/// @dev Requires solc >= 0.8.25 (or >= 0.8.24 with --evm-version cancun) for mcopy,
/// and EIP-2537 precompiles (Pectra/Prague) at runtime.
contract VerifierV2 {
    /// Distinct runtime code for the second verifier deployment.
    uint256 public constant VERIFIER_GENERATION = 2;


    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();
    /// The commitment is invalid
    /// @dev This can mean that provided commitment points and/or proof of knowledge are not on their
    /// curves, that pairing equation fails, or that the commitment and/or proof of knowledge is not for the
    /// commitment key.
    error CommitmentInvalid();

    // Addresses of precompiles
    uint256 constant PRECOMPILE_MODEXP = 0x05;
    uint256 constant PRECOMPILE_BLS12_G1ADD = 0x0b;
    uint256 constant PRECOMPILE_BLS12_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_BLS12_PAIR = 0x0f;

    // BLS12-381 scalar field Fr order R.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = 17999999724213646398602931979196468832;
    uint256 constant ALPHA_X_LO = 112793081290212374821450933827846736282294742150247795629487412307822907567125;
    uint256 constant ALPHA_Y_HI = 25288225269580209904036470993029560581;
    uint256 constant ALPHA_Y_LO = 3700762031983929595274568368785999973850708813533090182592159721717321749543;

    // Groth16 beta point in G2 (negated)
    uint256 constant BETA_NEG_X_0_HI = 30682327426880965957649324950997604401;
    uint256 constant BETA_NEG_X_0_LO = 78110162327377402013246875274982864467880178514834065989109098864293586666915;
    uint256 constant BETA_NEG_X_1_HI = 25626320753212223268844535378394267810;
    uint256 constant BETA_NEG_X_1_LO = 46223092524555536763980617072180322645518978033150664932899590810878458200038;
    uint256 constant BETA_NEG_Y_0_HI = 12942253484807289128729397571060930246;
    uint256 constant BETA_NEG_Y_0_LO = 50646272791783800306768897109947504820521213365563873258652128061019846271654;
    uint256 constant BETA_NEG_Y_1_HI = 20183393735173368652296169216687400400;
    uint256 constant BETA_NEG_Y_1_LO = 90166136871490965609470246631567632364876584726401284450224736107178322777302;

    // Groth16 gamma point in G2 (negated)
    uint256 constant GAMMA_NEG_X_0_HI = 15161203928713306374950003287948037781;
    uint256 constant GAMMA_NEG_X_0_LO = 22927085595295554276490116290343149396332486307054255268982277275112517283664;
    uint256 constant GAMMA_NEG_X_1_HI = 7269348789528157832049054259195825269;
    uint256 constant GAMMA_NEG_X_1_LO = 63477474611812754531024874185238053015582591712781437109284341797893521884176;
    uint256 constant GAMMA_NEG_Y_0_HI = 8420173785678803817783866150013424980;
    uint256 constant GAMMA_NEG_Y_0_LO = 78823439837019407342498658319691317308875160203924854696514820223419777902925;
    uint256 constant GAMMA_NEG_Y_1_HI = 8771762717031876044961414833541220338;
    uint256 constant GAMMA_NEG_Y_1_LO = 93125768138918127535523738759196045878470996162232023572884586316126075311988;

    // Groth16 delta point in G2 (negated)
    uint256 constant DELTA_NEG_X_0_HI = 32481237351934812663941674072858687675;
    uint256 constant DELTA_NEG_X_0_LO = 60831520841822900843079784092570625965325880553242336021026895847212091147605;
    uint256 constant DELTA_NEG_X_1_HI = 6411781931257695648308210366922599467;
    uint256 constant DELTA_NEG_X_1_LO = 114771212669346808719681758823481295034606778051722144681534656814100765902005;
    uint256 constant DELTA_NEG_Y_0_HI = 14023955421303286584364595680348021837;
    uint256 constant DELTA_NEG_Y_0_LO = 25690842444020706407937762237355760552836179943885809769544872986198863398112;
    uint256 constant DELTA_NEG_Y_1_HI = 9899181848412177540630086570993223798;
    uint256 constant DELTA_NEG_Y_1_LO = 19069993888656359338261967152582049564617453769345565916579825159168779984986;
    // Pedersen G point in G2
    uint256 constant PEDERSEN_G_X_0_HI = 17749069755042980238990171912682434240;
    uint256 constant PEDERSEN_G_X_0_LO = 23037663989564521196832638334232582811383856901466758512206048568467539085128;
    uint256 constant PEDERSEN_G_X_1_HI = 1763568758642047801376054076305941003;
    uint256 constant PEDERSEN_G_X_1_LO = 17810809396655319188676092803251150709845882448253882295633966830227749933383;
    uint256 constant PEDERSEN_G_Y_0_HI = 29667221686999712776132134490296447712;
    uint256 constant PEDERSEN_G_Y_0_LO = 10539338293640572390316405712490025336670342658432132529909704673047325426790;
    uint256 constant PEDERSEN_G_Y_1_HI = 33975482049528785679812825887457181911;
    uint256 constant PEDERSEN_G_Y_1_LO = 84475182697772488773635107229580543137648749604876913175711127417250765848203;

    // Pedersen GSigmaNeg point in G2
    uint256 constant PEDERSEN_GSIGMANEG_X_0_HI = 10065404855056483811264825026578010018;
    uint256 constant PEDERSEN_GSIGMANEG_X_0_LO = 41240193991748288480055396938144748444837066052013861163060054244748092546870;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_HI = 375352518083859539590459387316242416;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_LO = 2611147155318203696593473551682316642372300337647396475925728241291247768176;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_HI = 24988627102607251042759828945765864228;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_LO = 50031039718886008513238901038564638845493649134288744178368985085204753369433;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_HI = 8302872806693412899346693349293106838;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_LO = 75466190427045305062871392309174436322761654140751395621410880405105597996054;

    // Constant and public input points
    uint256 constant CONSTANT_X_HI = 17351529145801722530353499740909622247;
    uint256 constant CONSTANT_X_LO = 33137654333371517542550152979868044019994420079706911579902614240598653193185;
    uint256 constant CONSTANT_Y_HI = 543346192671624378106750126483352045;
    uint256 constant CONSTANT_Y_LO = 27822341678967800829301340508792991308424850522006211898094840280146190113453;
    uint256 constant PUB_0_X_HI = 24987727620780945638511062990979549290;
    uint256 constant PUB_0_X_LO = 8429176982721147333741155519725237224511020087824808895868538860251533091128;
    uint256 constant PUB_0_Y_HI = 9994525111361354595296160491433679528;
    uint256 constant PUB_0_Y_LO = 106584476577920663542937288365108724966968707570882150404660086816371137831605;
    uint256 constant PUB_1_X_HI = 33780676610433831987486405692306591804;
    uint256 constant PUB_1_X_LO = 80562250575105804245559995443822649455416851735819415576929629471895131589441;
    uint256 constant PUB_1_Y_HI = 31034397392973318630607393757264138439;
    uint256 constant PUB_1_Y_LO = 20318310827459543993761292863777227531611644036529412297189744757553215216209;
    uint256 constant PUB_2_X_HI = 18418118682924435652151920875953333857;
    uint256 constant PUB_2_X_LO = 24994599474463120564115457195051003054618360121126492283073211661071864094434;
    uint256 constant PUB_2_Y_HI = 5256024051910713336569450293775316195;
    uint256 constant PUB_2_Y_LO = 29091346666015060638097067697796121169641043886499990743994161745029627170524;
    uint256 constant PUB_3_X_HI = 33547037296333731343740307436278215772;
    uint256 constant PUB_3_X_LO = 18992954518841897641996204892356601151697334436497329105961310474385217137172;
    uint256 constant PUB_3_Y_HI = 10357314242462905598855968569929466646;
    uint256 constant PUB_3_Y_LO = 11077433286009876487296982517839147507086710282645537561077610901865501240216;
    uint256 constant PUB_4_X_HI = 28119890794748067238277175634359314488;
    uint256 constant PUB_4_X_LO = 15481036438364967259835949366906138760100581783601227813980529011883758793039;
    uint256 constant PUB_4_Y_HI = 18847213954909854459376056663840339645;
    uint256 constant PUB_4_Y_LO = 100439149078341729050747549104271448513325276481801394129001841927910459098396;
    uint256 constant PUB_5_X_HI = 30875578299690831350881556111754547476;
    uint256 constant PUB_5_X_LO = 56197117754985183116359595706785396541115995699108224027309122478959857046476;
    uint256 constant PUB_5_Y_HI = 2367516127829925514849698009769407414;
    uint256 constant PUB_5_Y_LO = 74532498722893757531954068152779854175088037106801470859684322895192160456614;
    uint256 constant PUB_6_X_HI = 23933656970443773579097397010614673049;
    uint256 constant PUB_6_X_LO = 26890993583621338823479937717027323657700700538283093151489719972243938465040;
    uint256 constant PUB_6_Y_HI = 15058526036410313852594791468926675733;
    uint256 constant PUB_6_Y_LO = 69599091543965153181006849221322226086785398595019737212352954814584707015043;
    uint256 constant PUB_7_X_HI = 31563282889818564688133185813726575914;
    uint256 constant PUB_7_X_LO = 47632621335217387034239231106405005356266939809362928424719693622648974844308;
    uint256 constant PUB_7_Y_HI = 21833740499245404775736642698942191030;
    uint256 constant PUB_7_Y_LO = 78738589594956700919967939282237685619052453125203804548567462258445805187960;
    uint256 constant PUB_8_X_HI = 23281335755754765292142334537641557682;
    uint256 constant PUB_8_X_LO = 103010031031753744649685514352152115417923000354927361272633075271725263956381;
    uint256 constant PUB_8_Y_HI = 25118144364732373444446031351331368073;
    uint256 constant PUB_8_Y_LO = 63354154940919274623920902346177412671231791831525081654073777595042670644216;
    uint256 constant PUB_9_X_HI = 18078211634561891536017634820384665794;
    uint256 constant PUB_9_X_LO = 55345787252409206324552181108758971372644462121343131711559865282013359478249;
    uint256 constant PUB_9_Y_HI = 25976460897352542824558897708041332604;
    uint256 constant PUB_9_Y_LO = 65648303154254123795668402835992318526114870327081625075293408197932496460505;
    uint256 constant PUB_10_X_HI = 14709815678779897011279344842187620905;
    uint256 constant PUB_10_X_LO = 96611693657588068998793367712096532839834885857329087985385740966579982272682;
    uint256 constant PUB_10_Y_HI = 16411243892307870732294231982453345308;
    uint256 constant PUB_10_Y_LO = 66904118260340251098746834896793194980759050527946141945134824040061745456490;
    uint256 constant PUB_11_X_HI = 23005318338929186889987564375132305463;
    uint256 constant PUB_11_X_LO = 84669495781359720528249804026448099266723672854678844313351707014563547050043;
    uint256 constant PUB_11_Y_HI = 6125223674691134180488724270019710256;
    uint256 constant PUB_11_Y_LO = 2793401937238110388454101886263438733900957411432129940985341096912281967849;
    uint256 constant PUB_12_X_HI = 6762087887811273628361388083389516459;
    uint256 constant PUB_12_X_LO = 5689105883482015346000985311526516754191547588123739466895216237103983548546;
    uint256 constant PUB_12_Y_HI = 25482539387557179085889436078505625460;
    uint256 constant PUB_12_Y_LO = 81951620648060028482717783268121602357135407982586654103759094398043692588255;
    uint256 constant PUB_13_X_HI = 26014007030378137909542094377650305583;
    uint256 constant PUB_13_X_LO = 112737186770994287875003537465067153593496867018716217386359654435619601939554;
    uint256 constant PUB_13_Y_HI = 33557523431783623153405996990130932938;
    uint256 constant PUB_13_Y_LO = 92961800955407331226795449284966885663179817225628778076850860345291644598997;
    uint256 constant PUB_14_X_HI = 5169359187628571964286620194298043179;
    uint256 constant PUB_14_X_LO = 35232922705193118668079473506273614433041982144229919334120532308528003030031;
    uint256 constant PUB_14_Y_HI = 6185633230829270399352154608295586260;
    uint256 constant PUB_14_Y_LO = 95368585492607269095929268708432980195205505794307411659444000398885343504413;
    uint256 constant PUB_15_X_HI = 13072393382311714152202448370770270199;
    uint256 constant PUB_15_X_LO = 44796620422960464605851391980289908331660827124890754222719667792254669966779;
    uint256 constant PUB_15_Y_HI = 22047676189004472616773024369237562711;
    uint256 constant PUB_15_Y_LO = 101878068353671418043963511214919383837395476295987574282147313918489628020238;
    uint256 constant PUB_16_X_HI = 11184457621173486405058556107666212672;
    uint256 constant PUB_16_X_LO = 79247609675952296295555965712505936770723463301389697610042502343508991796228;
    uint256 constant PUB_16_Y_HI = 19898199619852740013234541515156890721;
    uint256 constant PUB_16_Y_LO = 91385202744274834161625666387004924438474620210090068401958052977383952642351;
    uint256 constant PUB_17_X_HI = 29318292181315188871991590552889012509;
    uint256 constant PUB_17_X_LO = 107308008693944132535079280570840774078951167590689413010663112290960955315140;
    uint256 constant PUB_17_Y_HI = 27345879706084301774324634021969863756;
    uint256 constant PUB_17_Y_LO = 97900830178520358444498958734660707684828158545836569627113660351798125564496;

    /// Compute the public input linear combination.
    /// @notice Uses BLS12-381 G1 MSM precompile (EIP-2537) for efficient computation.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @param publicCommitments public inputs generated from pedersen commitments.
    /// @param commitments The Pedersen commitments from the proof (padded to 128 bytes each).
    /// @return x_hi The high part of the X coordinate of the resulting G1 point.
    /// @return x_lo The low part of the X coordinate.
    /// @return y_hi The high part of the Y coordinate.
    /// @return y_lo The low part of the Y coordinate.
    function publicInputMSM(
        uint256[17] calldata input,
        uint256[1] memory publicCommitments,
        uint256[4] memory commitments
    )
    internal view returns (uint256 x_hi, uint256 x_lo, uint256 y_hi, uint256 y_lo) {
        // The addition buffer holds the fixed point followed by the result of the MSM.
        bool success = true;
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            let terms := add(f, 0x80)
            let s
            // Element 0: PUB_0
            mstore(add(terms, 0x0), PUB_0_X_HI)
            mstore(add(terms, 0x20), PUB_0_X_LO)
            mstore(add(terms, 0x40), PUB_0_Y_HI)
            mstore(add(terms, 0x60), PUB_0_Y_LO)
            s := calldataload(input)
            mstore(add(terms, 0x80), s)
            success := and(success, lt(s, R))
            // Element 1: PUB_1
            mstore(add(terms, 0xa0), PUB_1_X_HI)
            mstore(add(terms, 0xc0), PUB_1_X_LO)
            mstore(add(terms, 0xe0), PUB_1_Y_HI)
            mstore(add(terms, 0x100), PUB_1_Y_LO)
            s := calldataload(add(input, 0x20))
            mstore(add(terms, 0x120), s)
            success := and(success, lt(s, R))
            // Element 2: PUB_2
            mstore(add(terms, 0x140), PUB_2_X_HI)
            mstore(add(terms, 0x160), PUB_2_X_LO)
            mstore(add(terms, 0x180), PUB_2_Y_HI)
            mstore(add(terms, 0x1a0), PUB_2_Y_LO)
            s := calldataload(add(input, 0x40))
            mstore(add(terms, 0x1c0), s)
            success := and(success, lt(s, R))
            // Element 3: PUB_3
            mstore(add(terms, 0x1e0), PUB_3_X_HI)
            mstore(add(terms, 0x200), PUB_3_X_LO)
            mstore(add(terms, 0x220), PUB_3_Y_HI)
            mstore(add(terms, 0x240), PUB_3_Y_LO)
            s := calldataload(add(input, 0x60))
            mstore(add(terms, 0x260), s)
            success := and(success, lt(s, R))
            // Element 4: PUB_4
            mstore(add(terms, 0x280), PUB_4_X_HI)
            mstore(add(terms, 0x2a0), PUB_4_X_LO)
            mstore(add(terms, 0x2c0), PUB_4_Y_HI)
            mstore(add(terms, 0x2e0), PUB_4_Y_LO)
            s := calldataload(add(input, 0x80))
            mstore(add(terms, 0x300), s)
            success := and(success, lt(s, R))
            // Element 5: PUB_5
            mstore(add(terms, 0x320), PUB_5_X_HI)
            mstore(add(terms, 0x340), PUB_5_X_LO)
            mstore(add(terms, 0x360), PUB_5_Y_HI)
            mstore(add(terms, 0x380), PUB_5_Y_LO)
            s := calldataload(add(input, 0xa0))
            mstore(add(terms, 0x3a0), s)
            success := and(success, lt(s, R))
            // Element 6: PUB_6
            mstore(add(terms, 0x3c0), PUB_6_X_HI)
            mstore(add(terms, 0x3e0), PUB_6_X_LO)
            mstore(add(terms, 0x400), PUB_6_Y_HI)
            mstore(add(terms, 0x420), PUB_6_Y_LO)
            s := calldataload(add(input, 0xc0))
            mstore(add(terms, 0x440), s)
            success := and(success, lt(s, R))
            // Element 7: PUB_7
            mstore(add(terms, 0x460), PUB_7_X_HI)
            mstore(add(terms, 0x480), PUB_7_X_LO)
            mstore(add(terms, 0x4a0), PUB_7_Y_HI)
            mstore(add(terms, 0x4c0), PUB_7_Y_LO)
            s := calldataload(add(input, 0xe0))
            mstore(add(terms, 0x4e0), s)
            success := and(success, lt(s, R))
            // Element 8: PUB_8
            mstore(add(terms, 0x500), PUB_8_X_HI)
            mstore(add(terms, 0x520), PUB_8_X_LO)
            mstore(add(terms, 0x540), PUB_8_Y_HI)
            mstore(add(terms, 0x560), PUB_8_Y_LO)
            s := calldataload(add(input, 0x100))
            mstore(add(terms, 0x580), s)
            success := and(success, lt(s, R))
            // Element 9: PUB_9
            mstore(add(terms, 0x5a0), PUB_9_X_HI)
            mstore(add(terms, 0x5c0), PUB_9_X_LO)
            mstore(add(terms, 0x5e0), PUB_9_Y_HI)
            mstore(add(terms, 0x600), PUB_9_Y_LO)
            s := calldataload(add(input, 0x120))
            mstore(add(terms, 0x620), s)
            success := and(success, lt(s, R))
            // Element 10: PUB_10
            mstore(add(terms, 0x640), PUB_10_X_HI)
            mstore(add(terms, 0x660), PUB_10_X_LO)
            mstore(add(terms, 0x680), PUB_10_Y_HI)
            mstore(add(terms, 0x6a0), PUB_10_Y_LO)
            s := calldataload(add(input, 0x140))
            mstore(add(terms, 0x6c0), s)
            success := and(success, lt(s, R))
            // Element 11: PUB_11
            mstore(add(terms, 0x6e0), PUB_11_X_HI)
            mstore(add(terms, 0x700), PUB_11_X_LO)
            mstore(add(terms, 0x720), PUB_11_Y_HI)
            mstore(add(terms, 0x740), PUB_11_Y_LO)
            s := calldataload(add(input, 0x160))
            mstore(add(terms, 0x760), s)
            success := and(success, lt(s, R))
            // Element 12: PUB_12
            mstore(add(terms, 0x780), PUB_12_X_HI)
            mstore(add(terms, 0x7a0), PUB_12_X_LO)
            mstore(add(terms, 0x7c0), PUB_12_Y_HI)
            mstore(add(terms, 0x7e0), PUB_12_Y_LO)
            s := calldataload(add(input, 0x180))
            mstore(add(terms, 0x800), s)
            success := and(success, lt(s, R))
            // Element 13: PUB_13
            mstore(add(terms, 0x820), PUB_13_X_HI)
            mstore(add(terms, 0x840), PUB_13_X_LO)
            mstore(add(terms, 0x860), PUB_13_Y_HI)
            mstore(add(terms, 0x880), PUB_13_Y_LO)
            s := calldataload(add(input, 0x1a0))
            mstore(add(terms, 0x8a0), s)
            success := and(success, lt(s, R))
            // Element 14: PUB_14
            mstore(add(terms, 0x8c0), PUB_14_X_HI)
            mstore(add(terms, 0x8e0), PUB_14_X_LO)
            mstore(add(terms, 0x900), PUB_14_Y_HI)
            mstore(add(terms, 0x920), PUB_14_Y_LO)
            s := calldataload(add(input, 0x1c0))
            mstore(add(terms, 0x940), s)
            success := and(success, lt(s, R))
            // Element 15: PUB_15
            mstore(add(terms, 0x960), PUB_15_X_HI)
            mstore(add(terms, 0x980), PUB_15_X_LO)
            mstore(add(terms, 0x9a0), PUB_15_Y_HI)
            mstore(add(terms, 0x9c0), PUB_15_Y_LO)
            s := calldataload(add(input, 0x1e0))
            mstore(add(terms, 0x9e0), s)
            success := and(success, lt(s, R))
            // Element 16: PUB_16
            mstore(add(terms, 0xa00), PUB_16_X_HI)
            mstore(add(terms, 0xa20), PUB_16_X_LO)
            mstore(add(terms, 0xa40), PUB_16_Y_HI)
            mstore(add(terms, 0xa60), PUB_16_Y_LO)
            s := calldataload(add(input, 0x200))
            mstore(add(terms, 0xa80), s)
            success := and(success, lt(s, R))
            // Element 17: PUB_17
            mstore(add(terms, 0xaa0), PUB_17_X_HI)
            mstore(add(terms, 0xac0), PUB_17_X_LO)
            mstore(add(terms, 0xae0), PUB_17_Y_HI)
            mstore(add(terms, 0xb00), PUB_17_Y_LO)
            s := mload(publicCommitments)
            mstore(add(terms, 0xb20), s)
            success := and(success, lt(s, R))

            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1MSM, terms, 0xb40, terms, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            // verifyProof has already subgroup-checked this commitment in the Pedersen pairing.
            mcopy(add(f, 0x80), commitments, 0x80)
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))

            x_hi := mload(f)
            x_lo := mload(add(f, 0x20))
            y_hi := mload(add(f, 0x40))
            y_lo := mload(add(f, 0x60))
        }
        if (!success) {
            // Either Public input not in field, or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert PublicInputNotInField();
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @notice There is no return value. If the function does not revert, the
    /// proof was successfully verified.
    /// @param proof the serialized proof, containing Ar (96 bytes G1), Bs (192 bytes G2),
    /// Krs (96 bytes G1) = 384 bytes total.
    /// Followed by commitments (1 × 96 bytes G1) and commitmentPok (96 bytes G1).
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        bytes calldata proof,
        uint256[17] calldata input
    ) public view {
        require(proof.length == 576, "invalid proof length");
        // Load commitment points and compute public commitment hashes
        uint256[1] memory publicCommitments;
        uint256[4] memory commitments;

        // Load commitment points from proof (padded to 128 bytes each in memory).
        // Translate canonical gnark infinity (0x40 || 0^95) to EIP-2537 all-zeros
        // and reject unflagged all-zeros, while leaving raw calldata untouched for hashing.
        bool commitmentValid = true;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            // Commitment 0: decode canonical 96-byte G1 from calldata into 128-byte EIP-2537 slot
            commitmentValid := and(commitmentValid, decodeG1(add(commitments, 0x0), add(proof.offset, 0x180)))
        }
        if (!commitmentValid) {
            revert CommitmentInvalid();
        }

        // Compute public commitment hashes
        uint256[] memory publicAndCommitmentCommitted;

        // Hash: keccak256(commitment_raw_bytes || publicAndCommitmentCommitted) % R
        // The commitment raw bytes are 96 bytes from calldata
        {
            bytes memory hashInput = abi.encodePacked(
                proof[384:480],
                publicAndCommitmentCommitted
            );
            publicCommitments[0] = uint256(keccak256(hashInput)) % R;
        }

        // Verify Pedersen commitments
        bool success;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }

            let f := mload(0x40)

            // Pair 0: e(commitment, GSigmaNeg)
            // Load commitment G1 point (already padded in commitments memory)
            mcopy(f, commitments, 0x80)
            // GSigmaNeg G2 point
            mstore(add(f, 0x80), PEDERSEN_GSIGMANEG_X_0_HI)
            mstore(add(f, 0xa0), PEDERSEN_GSIGMANEG_X_0_LO)
            mstore(add(f, 0xc0), PEDERSEN_GSIGMANEG_X_1_HI)
            mstore(add(f, 0xe0), PEDERSEN_GSIGMANEG_X_1_LO)
            mstore(add(f, 0x100), PEDERSEN_GSIGMANEG_Y_0_HI)
            mstore(add(f, 0x120), PEDERSEN_GSIGMANEG_Y_0_LO)
            mstore(add(f, 0x140), PEDERSEN_GSIGMANEG_Y_1_HI)
            mstore(add(f, 0x160), PEDERSEN_GSIGMANEG_Y_1_LO)

            // Pair 1: e(Pok, G)
            // Decode canonical 96-byte PoK from proof calldata (at offset after commitments)
            success := decodeG1(add(f, 0x180), add(proof.offset, 0x1e0))
            // G point
            mstore(add(f, 0x200), PEDERSEN_G_X_0_HI)
            mstore(add(f, 0x220), PEDERSEN_G_X_0_LO)
            mstore(add(f, 0x240), PEDERSEN_G_X_1_HI)
            mstore(add(f, 0x260), PEDERSEN_G_X_1_LO)
            mstore(add(f, 0x280), PEDERSEN_G_Y_0_HI)
            mstore(add(f, 0x2a0), PEDERSEN_G_Y_0_LO)
            mstore(add(f, 0x2c0), PEDERSEN_G_Y_1_HI)
            mstore(add(f, 0x2e0), PEDERSEN_G_Y_1_LO)

            // BLS12_PAIR: 2 pairs × 384 bytes = 768 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x300, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            revert CommitmentInvalid();
        }

        (uint256 Lx_hi, uint256 Lx_lo, uint256 Ly_hi, uint256 Ly_lo) = publicInputMSM(
            input,
            publicCommitments,
            commitments
        );

        // Verify the Groth16 pairing equation:
        // e(A, B) · e(C, -δ) · e(α, -β) · e(L_pub, -γ) = 1
        //
        // Pairing input: 4 pairs × (G1[128] + G2[256]) = 4 × 384 = 1536 bytes
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            function decodeG2(dst, src) -> ok {
                // gnark-crypto serializes G2 as (X.A1, X.A0, Y.A1, Y.A0);
                // EIP-2537 expects (X.A0, X.A1, Y.A0, Y.A1). Check canonical
                // infinity (0x40 || 0^191) and reject unflagged all-zeros before reordering.
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let w3 := calldataload(add(src, 0x60))
                let w4 := calldataload(add(src, 0x80))
                let w5 := calldataload(add(src, 0xa0))
                let rest := or(or(w1, w2), or(w3, or(w4, w5)))
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                // X.A0
                mstore(dst, shr(128, shl(128, w1)))
                mstore(add(dst, 0x20), w2)
                // X.A1
                mstore(add(dst, 0x40), shr(128, w0))
                mstore(add(dst, 0x60), or(shl(128, w0), shr(128, w1)))
                // Y.A0
                mstore(add(dst, 0x80), shr(128, shl(128, w4)))
                mstore(add(dst, 0xa0), w5)
                // Y.A1
                mstore(add(dst, 0xc0), shr(128, w3))
                mstore(add(dst, 0xe0), or(shl(128, w3), shr(128, w4)))
            }

            let f := mload(0x40)

            // Pair 0: e(A, B)
            // A (G1): 96 bytes at proof offset 0x00
            success := decodeG1(f, proof.offset)
            // B (G2): 192 bytes at proof offset 0x60
            success := and(success, decodeG2(add(f, 0x80), add(proof.offset, 0x60)))

            // Pair 1: e(C, -δ)
            // C (G1): 96 bytes at proof offset 0x120
            success := and(success, decodeG1(add(f, 0x180), add(proof.offset, 0x120)))
            // -δ (constant G2)
            mstore(add(f, 0x200), DELTA_NEG_X_0_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_0_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_1_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_1_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_0_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_0_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_1_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_1_LO)

            // Pair 2: e(α, -β)
            mstore(add(f, 0x300), ALPHA_X_HI)
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)
            mstore(add(f, 0x380), BETA_NEG_X_0_HI)
            mstore(add(f, 0x3a0), BETA_NEG_X_0_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_1_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_1_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_0_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_0_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_1_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_1_LO)

            // Pair 3: e(L_pub, -γ)
            mstore(add(f, 0x480), Lx_hi)
            mstore(add(f, 0x4a0), Lx_lo)
            mstore(add(f, 0x4c0), Ly_hi)
            mstore(add(f, 0x4e0), Ly_lo)
            mstore(add(f, 0x500), GAMMA_NEG_X_0_HI)
            mstore(add(f, 0x520), GAMMA_NEG_X_0_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_1_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_1_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_0_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_0_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_1_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_1_LO)

            // BLS12_PAIR: 4 pairs × 384 bytes = 1536 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x600, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}
